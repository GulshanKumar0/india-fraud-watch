package main

import (
 "archive/zip"
 "bytes"
 "context"
 "errors"
 "io"
 "net/http"
 "os"
 "strings"
 "testing"
)

type repeatFeedReader struct{chunk string;remaining int64;offset int}
func(r *repeatFeedReader)Read(p []byte)(int,error){
 if r.remaining==0{return 0,io.EOF}
 if int64(len(p))>r.remaining{p=p[:int(r.remaining)]}
 n:=0
 for n<len(p){k:=copy(p[n:],r.chunk[r.offset:]);n+=k;r.offset=(r.offset+k)%len(r.chunk)}
 r.remaining-=int64(n);return n,nil
}

func TestV1014LargeURLhausFeed(t *testing.T){
 // Feed is greater than the old 64 MiB limit while the test generates it incrementally.
 prefix:="#"+strings.Repeat("x",1022)+"\n"
 size:=int64(82<<20)
 suffix:="1,2027-01-02,https://sbi-test.example/login,online\n2,2027-01-02,https://sbi-test.example/login,online\n3,2027-01-02,https://unrelated.example/,online\n"
 a:=newApp(t.TempDir());c:=defaults();c.Keys["URLhaus"]="private-fixture"
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  if r.URL.Scheme!="https"||r.URL.Host!="urlhaus-api.abuse.ch"||r.URL.Path!="/v2/files/exports/private-fixture/recent.csv"{t.Fatal("provider endpoint changed")}
  return &http.Response{StatusCode:200,ContentLength:size+int64(len(suffix)),Body:io.NopCloser(io.MultiReader(&repeatFeedReader{chunk:prefix,remaining:size},strings.NewReader(suffix)))},nil
 })}
 a.scanURLhaus(context.Background(),c)
 h:=a.store.Health["URLhaus"];if h.State!="Connected"||h.Count!=1||!strings.Contains(h.Detail,"82.00 MiB")||!strings.Contains(h.Detail,"3 URL rows parsed")||strings.Contains(h.Detail,"private-fixture"){t.Fatalf("bad health: %+v",h)}
 if len(a.store.Findings)!=1{t.Fatal("brand filtering/dedup failed")}
 files,e:=os.ReadDir(a.dir);if e!=nil{t.Fatal(e)};for _,f:=range files{if strings.HasPrefix(f.Name(),".urlhaus-feed-"){t.Fatal("temporary feed not removed")}}
}

type interruptedFeed struct{sent bool}
func(r *interruptedFeed)Read(p []byte)(int,error){if r.sent{return 0,io.ErrUnexpectedEOF};r.sent=true;return copy(p,"1,2027-01-02,https://sbi-test.example/login,online\n"),nil}

func TestV1014InterruptedAndOversized(t *testing.T){
 for _,tc:=range []struct{name string;response *http.Response;want string}{
  {"interrupted",&http.Response{StatusCode:200,ContentLength:-1,Body:io.NopCloser(&interruptedFeed{})},"ended before"},
  {"oversized",&http.Response{StatusCode:200,ContentLength:urlhausMaxBytes+1,Body:io.NopCloser(strings.NewReader(""))},"256 MiB limit"},
  {"truncated",&http.Response{StatusCode:200,ContentLength:1000,Body:io.NopCloser(strings.NewReader("1,2027-01-02,https://sbi-test.example/login,online\n"))},"ended before"},
  {"rate limited",&http.Response{StatusCode:429,ContentLength:0,Body:io.NopCloser(strings.NewReader(""))},"HTTP 429"},
 }{
  t.Run(tc.name,func(t *testing.T){
   a:=newApp(t.TempDir());c:=defaults();c.Keys["URLhaus"]="private-fixture"
   a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){return tc.response,nil})}
   a.scanURLhaus(context.Background(),c)
   h:=a.store.Health["URLhaus"];if h.State!="Error"||!strings.Contains(h.Detail,tc.want)||strings.Contains(h.Detail,"private-fixture")||len(a.store.Findings)!=0{t.Fatalf("unexpected result %+v",h)}
  })
 }
}

func TestV1014ZIPAndCancellation(t *testing.T){
 var b bytes.Buffer;z:=zip.NewWriter(&b);w,e:=z.Create("recent.csv");if e!=nil{t.Fatal(e)};io.WriteString(w,"1,2027-01-02,https://sbi-test.example/login,online\n");if e=z.Close();e!=nil{t.Fatal(e)}
 c:=defaults();a:=newApp(t.TempDir());c.Keys["URLhaus"]="fixture"
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){return &http.Response{StatusCode:200,ContentLength:int64(b.Len()),Body:io.NopCloser(bytes.NewReader(b.Bytes()))},nil})}
 a.scanURLhaus(context.Background(),c);if a.store.Health["URLhaus"].State!="Connected"||len(a.store.Findings)!=1{t.Fatal("ZIP support failed")}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 _,_,e=fetchURLhausFeed(ctx,a.client,a.dir,"fixture",c.Brands,func(string,int){})
 if !errors.Is(e,context.Canceled){t.Fatalf("cancellation not honored: %v",e)}
}
