package main

import (
 "bytes"
 "encoding/csv"
 "errors"
 "fmt"
 "io"
 "net/http"
 "strings"
)

const maxPhishTankCSV = 32 << 20
const manualPhishTankSource = "PhishTank (CSV import)"
const maxPhishTankRows = 100000

// Only the provider's CSV shape is accepted. The exported flags are claims in
// an analyst-supplied file, not authenticated live provider results.
func parsePhishTankCSV(data []byte)(items []Item, rows int, err error){
 data=bytes.TrimPrefix(data,[]byte{0xef,0xbb,0xbf})
 reader:=csv.NewReader(bytes.NewReader(data))
 header,e:=reader.Read();if e!=nil{return nil,0,errors.New("Invalid or empty PhishTank CSV")}
 columns:=map[string]int{}
 for i,h:=range header{h=strings.ToLower(strings.TrimSpace(h));if _,exists:=columns[h];exists{return nil,0,errors.New("CSV contains duplicate column names")};columns[h]=i}
 for _,required:=range []string{"phish_id","url","verified","online"}{if _,ok:=columns[required];!ok{return nil,0,errors.New("Expected PhishTank online-valid.csv with phish_id, url, verified and online columns")}}
 seen:=map[string]bool{}
 for{
  row,e:=reader.Read()
  if e==io.EOF{break}
  if e!=nil{return nil,0,errors.New("Malformed CSV; no records imported")}
  rows++;if rows>maxPhishTankRows{return nil,0,errors.New("CSV exceeds 100,000 rows; no records imported")}
  if strings.TrimSpace(row[columns["phish_id"]])==""||!strings.EqualFold(strings.TrimSpace(row[columns["verified"]]),"yes")||!strings.EqualFold(strings.TrimSpace(row[columns["online"]]),"yes"){continue}
  raw,_,ok:=validURL(row[columns["url"]]);if !ok||seen[raw]{continue}
  target:="";if i,ok:=columns["target"];ok{target=shortText(row[i],160)}
  seen[raw]=true;items=append(items,Item{URL:raw,Target:target})
 }
 return items,rows,nil
}

func (a *App) registerPhishTankImport(mux *http.ServeMux){
 mux.HandleFunc("/api/phishtank/import",func(w http.ResponseWriter,r *http.Request){
  fail:=func(code int,msg string){writeJSON(w,code,map[string]string{"error":msg})}
  // The enclosing local API handler requires POST, loopback and its session token.
  if r.Header.Get("Content-Type")!="text/csv"{fail(415,"Choose a PhishTank CSV file");return}
  a.mu.Lock();blocked:=a.running||a.readOnly;a.mu.Unlock()
  if blocked{fail(409,"Stop monitoring and ensure state is writable before importing");return}
  data,e:=io.ReadAll(r.Body);if e!=nil||len(data)>maxPhishTankCSV{fail(413,"CSV could not be read or exceeds 32 MB");return}
  items,rows,e:=parsePhishTankCSV(data);if e!=nil{fail(400,e.Error());return}
  a.mu.Lock();defer a.mu.Unlock()
  if a.running||a.readOnly{fail(409,"Stop monitoring and ensure state is writable before importing");return}
  before:=len(a.store.Findings)
  matched:=a.ingestLocked(items,manualPhishTankSource,a.store.Config)
  if a.errs!=""{fail(500,"Local save failed; check disk and retry after resolving the error");return}
  writeJSON(w,200,map[string]any{"rows":rows,"eligible":len(items),"matched":matched,"new":len(a.store.Findings)-before,"message":fmt.Sprintf("%d CSV rows; %d unique valid online/verified URL claims; %d retained brand matches; %d new candidates",rows,len(items),matched,len(a.store.Findings)-before)})
 })
}
