package main

import (
 "archive/zip"
 "context"
 "encoding/csv"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "os"
 "strings"
 "time"
)

const urlhausMaxBytes int64 = 256 << 20
const urlhausTimeout = 180 * time.Second
const urlhausMaxCandidates = 20000

type urlhausStats struct{
 bytes, total int64
 urls int
 capped bool
}

func mib(n int64)float64{return float64(n)/float64(1<<20)}

// Only the URLhaus download uses the larger limits. Progress lives in memory
// during a scan, avoiding repeated writes of the entire existing state file.
func (a *App) urlhausProgress(detail string,count int){
 a.mu.Lock();defer a.mu.Unlock()
 a.store.Health["URLhaus"]=Health{"Running",detail,now(),count}
}

type urlhausProgressWriter struct{
 dst io.Writer
 n,total int64
 last time.Time
 report func(int64,int64)
 err error
}
func (p *urlhausProgressWriter) Write(b []byte)(int,error){
 n,e:=p.dst.Write(b);p.n+=int64(n)
 if e!=nil{p.err=e}
 if time.Since(p.last)>=time.Second{
  p.last=time.Now();p.report(p.n,p.total)
 }
 return n,e
}

// Download to a bounded temporary file, then process records one at a time.
// A failed or cancelled download/parse is never committed to findings.
func fetchURLhausFeed(ctx context.Context,client *http.Client,dir,key string,brands []Brand,progress func(string,int))(items []Item,stats urlhausStats,err error){
 downloadClient:=*client
 downloadClient.Timeout=urlhausTimeout
 endpoint:="https://urlhaus-api.abuse.ch/v2/files/exports/"+url.PathEscape(key)+"/recent.csv"
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,endpoint,nil)
 if e!=nil{return nil,stats,errors.New("invalid URLhaus provider request")}
 req.Header.Set("User-Agent","IndiaFraudWatch/"+version+" defensive research")
 resp,e:=downloadClient.Do(req)
 if e!=nil{if ctx.Err()!=nil{return nil,stats,ctx.Err()};return nil,stats,providerConnectionError(e)}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{return nil,stats,providerHTTPError(resp.StatusCode)}
 stats.total=resp.ContentLength
 if resp.ContentLength>urlhausMaxBytes{return nil,stats,errors.New("URLhaus download exceeds 256 MiB limit")}
 f,e:=os.CreateTemp(dir,".urlhaus-feed-*.tmp")
 if e!=nil{return nil,stats,errors.New("Cannot create temporary URLhaus download file; check local disk access")}
 defer func(){f.Close();os.Remove(f.Name())}()
 report:=func(n,total int64){
  detail:=fmt.Sprintf("Downloading URLhaus feed: %.2f MiB received",mib(n))
  if total>0{detail+=fmt.Sprintf(" / %.2f MiB (%.0f%%)",mib(total),float64(n)*100/float64(total))}
  progress(detail,0)
 }
 report(0,stats.total)
 writer:=&urlhausProgressWriter{dst:f,total:stats.total,report:report}
 _,e=io.CopyBuffer(writer,io.LimitReader(resp.Body,urlhausMaxBytes+1),make([]byte,128<<10))
 stats.bytes=writer.n
 if writer.err!=nil{return nil,stats,errors.New("Cannot write temporary URLhaus download; check disk space")}
 if e!=nil{return nil,stats,providerReadError(e)}
 if stats.bytes>urlhausMaxBytes{return nil,stats,errors.New("URLhaus download exceeds 256 MiB limit")}
 if resp.ContentLength>=0&&stats.bytes!=resp.ContentLength{return nil,stats,providerReadError(io.ErrUnexpectedEOF)}
 if ctx.Err()!=nil{return nil,stats,ctx.Err()}
 // Close HTTP response promptly; CSV parsing has its own cancellation checks.
 resp.Body.Close()
 progress(fmt.Sprintf("Downloaded %.2f MiB; parsing CSV records",mib(stats.bytes)),0)
 if _,e=f.Seek(0,io.SeekStart);e!=nil{return nil,stats,errors.New("Cannot read temporary URLhaus download")}
 var magic [2]byte
 if _,e=io.ReadFull(f,magic[:]);e!=nil{return nil,stats,errors.New("Empty or invalid URLhaus response")}
 if _,e=f.Seek(0,io.SeekStart);e!=nil{return nil,stats,errors.New("Cannot read temporary URLhaus download")}
 var input io.Reader=f
 if string(magic[:])=="PK"{
  z,e:=zip.NewReader(f,stats.bytes);if e!=nil{return nil,stats,errors.New("Invalid URLhaus ZIP archive")}
  var entry *zip.File
  for _,candidate:=range z.File{if !candidate.FileInfo().IsDir()&&strings.HasSuffix(strings.ToLower(candidate.Name),".csv"){entry=candidate;break}}
  if entry==nil{return nil,stats,errors.New("URLhaus ZIP does not contain a CSV file")}
  if entry.UncompressedSize64>uint64(urlhausMaxBytes){return nil,stats,errors.New("Expanded URLhaus CSV exceeds 256 MiB limit")}
  rc,e:=entry.Open();if e!=nil{return nil,stats,errors.New("Cannot read URLhaus ZIP entry")};defer rc.Close();input=rc
 }
 items,e=parseURLhausStream(ctx,input,brands,&stats,progress)
 if e!=nil{return nil,stats,e}
 return items,stats,nil
}

func parseURLhausStream(ctx context.Context,input io.Reader,brands []Brand,stats *urlhausStats,progress func(string,int))([]Item,error){
 limited:=&io.LimitedReader{R:input,N:urlhausMaxBytes+1}
 reader:=csv.NewReader(limited)
 reader.Comment='#';reader.FieldsPerRecord=-1;reader.LazyQuotes=true;reader.ReuseRecord=true
 var items []Item
 seen:=map[string]bool{}
 last:=time.Now()
 for{
  if ctx.Err()!=nil{return nil,ctx.Err()}
  row,e:=reader.Read()
  if e==io.EOF{break}
  if e!=nil{return nil,errors.New("Invalid or interrupted URLhaus CSV; no results imported")}
  if limited.N==0{return nil,errors.New("Expanded URLhaus CSV exceeds 256 MiB limit")}
  if len(row)<3{continue}
  raw:=strings.TrimSpace(row[2]);lower:=strings.ToLower(raw)
  if !strings.HasPrefix(lower,"http://")&&!strings.HasPrefix(lower,"https://"){continue}
  stats.urls++
  item:=Item{URL:raw}
  normalized,_,_,_,ok:=classifyEvidence(item,brands)
  if ok&&!seen[normalized]{
   if len(items)<urlhausMaxCandidates{seen[normalized]=true;items=append(items,Item{URL:normalized})}else{stats.capped=true}
  }
  if time.Since(last)>=time.Second{
   last=time.Now()
   progress(fmt.Sprintf("Downloaded %.2f MiB; %d URL rows parsed; %d brand candidates found",mib(stats.bytes),stats.urls,len(items)),len(items))
  }
 }
 if limited.N==0{return nil,errors.New("Expanded URLhaus CSV exceeds 256 MiB limit")}
 if ctx.Err()!=nil{return nil,ctx.Err()}
 return items,nil
}

func (a *App) scanURLhaus(ctx context.Context,c Config){
 items,stats,e:=fetchURLhausFeed(ctx,a.client,a.dir,c.Keys["URLhaus"],c.Brands,a.urlhausProgress)
 if e!=nil{
  state:="Error"
  if ctx.Err()==context.Canceled||errors.Is(e,context.Canceled){state="Stopped"}
  a.health("URLhaus",state,fmt.Sprintf("%s; %.2f MiB received; retry on next eligible scan (minimum five-minute interval)",e.Error(),mib(stats.bytes)),0)
  return
 }
 if stats.urls==0{a.health("URLhaus","Partial",fmt.Sprintf("Downloaded %.2f MiB; no parseable URL rows",mib(stats.bytes)),0);return}
 if ctx.Err()!=nil{a.health("URLhaus","Stopped","Scan interrupted before importing results; retry at next eligible scan",0);return}
 count:=a.ingest(items,"URLhaus",c)
 state:="Connected"
 detail:=fmt.Sprintf("Downloaded %.2f MiB; %d URL rows parsed; %d retained brand matches",mib(stats.bytes),stats.urls,count)
 if stats.capped||count<len(items){state="Partial";detail+="; local candidate retention limit reached"}
 a.health("URLhaus",state,detail,count)
}
