package main

import(
 "bytes"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

const phishCSVFixture = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"+
 "1,https://sbi-kyc.example/login,https://example.com/report,2027-01-01,yes,2027-01-01,yes,SBI\n"+
 "2,https://sbi-kyc.example/login,,2027-01-01,yes,2027-01-01,yes,SBI\n"+
 "3,https://hdfcbank.example/login,,2027-01-01,no,2027-01-01,yes,HDFC Bank\n"+
 "4,https://sbi-offline.example/login,,2027-01-01,yes,2027-01-01,no,SBI\n"+
 "5,https://sbi.co.in/login,,2027-01-01,yes,2027-01-01,yes,SBI\n"+
 "6,https://unrelated.example/,,2027-01-01,yes,2027-01-01,yes,Other\n"

func TestV1013CSVParser(t *testing.T){
 items,rows,e:=parsePhishTankCSV([]byte("\xef\xbb\xbf"+phishCSVFixture))
 if e!=nil||rows!=6||len(items)!=3{t.Fatalf("unexpected result: %d %d %v",rows,len(items),e)}
 for _,bad:=range []string{"url,target\nhttps://example.com,SBI\n","phish_id,url,verified,online\n1,\"unterminated,yes,yes","phish_id,url,verified,online,url\n1,x,yes,yes,y"}{
  if _,_,e:=parsePhishTankCSV([]byte(bad));e==nil{t.Fatal("invalid CSV accepted")}
 }
}
func TestV1013CSVLocalImport(t *testing.T){
 dir:=t.TempDir();a:=newApp(dir);a.store.Config.Enabled["PhishTank"]=false
 a.store.Config.Keys["VirusTotal"]="keep-private";a.store.Health["OpenPhish"]=Health{State:"Connected",Detail:"previous feed"}
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){t.Fatal("import attempted outbound request");return nil,nil})}
 post:=func(csv string,token bool)*httptest.ResponseRecorder{
  req:=httptest.NewRequest("POST","http://127.0.0.1:8766/api/phishtank/import",bytes.NewBufferString(csv))
  req.Header.Set("Content-Type","text/csv");if token{req.Header.Set("X-Local-Token",a.token)};rec:=httptest.NewRecorder();a.handler().ServeHTTP(rec,req);return rec
 }
 if r:=post(phishCSVFixture,false);r.Code!=403{t.Fatal("missing token accepted")}
 if r:=post("url,target\nnot csv",true);r.Code!=400||len(a.store.Findings)!=0{t.Fatal("invalid import mutated state")}
 a.running=true;if r:=post(phishCSVFixture,true);r.Code!=409{t.Fatal("import allowed during monitoring")};a.running=false
 r:=post(phishCSVFixture,true);var result struct{Rows,Eligible,Matched,New int}
 if r.Code!=200||json.Unmarshal(r.Body.Bytes(),&result)!=nil||result.Rows!=6||result.Eligible!=3||result.Matched!=1||result.New!=1{t.Fatalf("bad import: %s",r.Body.String())}
 if len(a.store.Findings)!=1{t.Fatal("brand filter or dedup failed")}
 key:="https://sbi-kyc.example/login"
 f:=a.store.Findings[key]
 if len(f.Sources)!=1||f.Sources[0]!=manualPhishTankSource||!strings.Contains(strings.Join(f.Reasons,";"),"authenticity and freshness not independently checked"){t.Fatalf("incorrect provenance: %+v",f)}
 f.Status="Reviewed: suspicious";a.store.Findings[key]=f
 r=post(phishCSVFixture,true);json.Unmarshal(r.Body.Bytes(),&result)
 if r.Code!=200||result.New!=0||a.store.Findings[key].Status!="Reviewed: suspicious"{t.Fatal("re-import duplicated or overwrote review")}
 a.ingest([]Item{{URL:key}},"PhishTank",a.store.Config)
 officialOnly:=a.store.Findings[key];officialOnly.Sources=[]string{"PhishTank"}
 if score(a.store.Findings[key])!=score(officialOnly){t.Fatal("same provider evidence was double counted")}
 b:=newApp(dir)
 if b.store.Config.Keys["VirusTotal"]!="keep-private"||b.store.Config.Enabled["PhishTank"]||b.store.Health["OpenPhish"].State!="Connected"||len(b.store.Findings)!=1||b.store.Findings[key].Status!="Reviewed: suspicious"{t.Fatal("state not preserved")}
}
