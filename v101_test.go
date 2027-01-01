package main

import (
 "context"
 "errors"
 "net"
 "net/http"
 "strings"
 "testing"
 "crypto/tls"
)

func TestV101ObservedHosts(t *testing.T) {
 for _,tc:=range []struct{input,host string;valid bool}{
  {" HTTPS://SBI-KYC.Example.:443/login#section ","sbi-kyc.example",true},
  {"http://hdfcbank.example/pay","hdfcbank.example",true},
  {"https://sbi.co.in@other.example/","",false},
  {"https://host.example:65536/","",false},
  {"https://hidden.onion/","",false},
  {"https://test.localhost/","",false},
 }{
  _,h,ok:=validURL(tc.input);if ok!=tc.valid||h!=tc.host{t.Errorf("%q: host=%q valid=%v",tc.input,h,ok)}
 }
}

func TestV101BreachDiagnostics(t *testing.T){
 for _,tc:=range []struct{status int;err error;want string}{
  {401,nil,"HTTP 401"},
  {403,nil,"HTTP 403"},
  {404,nil,"HTTP 404"},
  {429,nil,"HTTP 429"},
  {502,nil,"HTTP 502"},
  {0,&net.DNSError{Err:"no such host",Name:"secret-example"},"DNS lookup failed"},
  {0,tls.RecordHeaderError{Msg:"private diagnostic"},"HTTPS/TLS protocol mismatch"},
  {0,errors.New("private token test"),"provider connection failed"},
  {200,nil,"Invalid reported-victim API response"},
 }{
  a:=newApp(t.TempDir());c:=defaults();c.Enabled[srcBreach]=true;c.Keys[srcBreach]="private-key-fixture"
  a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
   if r.URL.Scheme!="https"||r.URL.Host!="api-pro.ransomware.live"||r.URL.Path!="/victims/"||r.Header.Get("X-API-KEY")!=c.Keys[srcBreach]{t.Fatal("provider authentication or destination changed")}
   if tc.err!=nil{return nil,tc.err};v:=mockJSON("invalid provider data with private-key-fixture");v.StatusCode=tc.status;return v,nil
  })}
  a.scanBreaches(context.Background(),c)
  h:=a.store.Health[srcBreach]
  if h.State!="Error"||!strings.Contains(h.Detail,tc.want)||!strings.Contains(h.Detail,"api-pro.ransomware.live/victims/ (HTTPS)")||strings.Contains(h.Detail,"private")||strings.Contains(h.Detail,"secret-example"){t.Fatalf("unexpected diagnostics: %+v",h)}
 }
}
