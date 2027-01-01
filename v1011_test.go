package main

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestV1011RetryOnlyOldRedirect(t *testing.T){
 for _,tc:=range []struct{detail string;retry bool}{
  {"provider returned HTTP 308. Provider: api-pro.ransomware.live (HTTPS).",true},
  {"provider returned HTTP 308. Provider: api-pro.ransomware.live/victims/ (HTTPS).",false},
  {"provider returned HTTP 429. Provider: api-pro.ransomware.live (HTTPS).",false},
 }{
  dir:=t.TempDir();a:=newApp(dir);a.store.Schema=10;a.store.Config.Keys[srcBreach]="test-key";a.store.LastFetch[srcBreach]=time.Now();a.store.Health[srcBreach]=Health{State:"Error",Detail:tc.detail};a.saveLocked()
  b:=newApp(dir);if b.eligible(srcBreach,6*time.Hour)!=tc.retry||b.store.Config.Keys[srcBreach]!="test-key"{t.Fatalf("retry or state preservation failed: %s",tc.detail)}
  if !tc.retry{continue}
  count:=0;b.store.Config.Enabled[srcBreach]=true;b.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
   count++;if r.URL.Scheme!="https"||r.URL.Host!="api-pro.ransomware.live"||r.URL.Path!="/victims/"||r.URL.Query().Get("country")!="IN"||r.Header.Get("X-API-KEY")!="test-key"{t.Fatal("unsafe or incorrect request")}
   return mockJSON(`{"victims":[]}`),nil
  })}
  b.scanBreaches(context.Background(),b.store.Config)
  if count!=2||b.store.Health[srcBreach].State!="Connected"||!strings.Contains(b.store.Health[srcBreach].Detail,"2 month queries succeeded"){t.Fatalf("unexpected result: %+v",b.store.Health[srcBreach])}
  raw,e:=os.ReadFile(filepath.Join(dir,"state.json"));var saved Store;if e!=nil||json.Unmarshal(raw,&saved)!=nil||saved.Schema!=10||saved.Config.Keys[srcBreach]!="test-key"{t.Fatal("state not saved")}
  if newApp(dir).eligible(srcBreach,6*time.Hour){t.Fatal("normal cooldown was not restored")}
 }
}

func TestV1011RejectDowngrade(t *testing.T){
 a:=newApp(t.TempDir());original,_:=http.NewRequest("GET","https://api-pro.ransomware.live/victims/",nil)
 downgrade,_:=http.NewRequest("GET","http://api-pro.ransomware.live/victims/",nil)
 if a.client.CheckRedirect(downgrade,[]*http.Request{original})!=http.ErrUseLastResponse{t.Fatal("HTTPS downgrade permitted")}
}


func TestV1011ReadDiagnostics(t *testing.T){
 for _,tc:=range []struct{err error;want string}{
  {context.DeadlineExceeded,"timed out"},
  {io.ErrUnexpectedEOF,"ended before"},
  {context.Canceled,"cancelled"},
  {errors.New("private-key-fixture"),"read failed"},
 } {
  got:=providerReadError(tc.err).Error();if !strings.Contains(got,tc.want)||strings.Contains(got,"private-key-fixture"){t.Fatal(got)}
 }
}
