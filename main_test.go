package main

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestClassify(t *testing.T) {
 b:=defaults().Brands
 for _,tc:=range []struct{u,target string; want bool}{
 {"https://sbi-kyc.example/","",true},
 {"https://www.sbi.co.in/login","",false},
 {"https://not-a-bank.example/","HDFC Bank",true},
 {"https://benign.example/","",false},
 {"https://sbi.co.in.evil.example/","",true},
 {"https://127.0.0.1/sbi","",false},
 {"javascript:alert(1)","",false},
 {"https://abc.example/possible","",false},
 } {_,_,_,got:=classify(Item{URL:tc.u,Target:tc.target},b);if got!=tc.want{t.Errorf("%s: got %v want %v",tc.u,got,tc.want)}}
}
func TestDedupAndRedaction(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults()
 f:=[]Item{{URL:"https://sbi-kyc.example/"}}
 a.ingest(f,"OpenPhish",c);a.ingest(f,"PhishTank",c);a.ingest(f,"PhishTank",c)
 if len(a.store.Findings)!=1{t.Fatal("dedup failed")}
 for _,v:=range a.store.Findings{if len(v.Sources)!=2||v.Score!=100{t.Fatalf("unexpected evidence: %+v",v)}}
 a.store.Config.Keys["VirusTotal"]="a-private-key"
 req:=httptest.NewRequest("GET","http://127.0.0.1:8766/api/state",nil);req.Header.Set("X-Local-Token",a.token);rec:=httptest.NewRecorder();a.handler().ServeHTTP(rec,req)
 if rec.Code!=200||strings.Contains(rec.Body.String(),"a-private-key")||!strings.Contains(rec.Body.String(),"hxxps://sbi-kyc[.]example/"){t.Fatal("state redaction failed")}
 var data map[string]any;if json.Unmarshal(rec.Body.Bytes(),&data)!=nil{t.Fatal("invalid state")}
 no:=httptest.NewRecorder();a.handler().ServeHTTP(no,httptest.NewRequest(http.MethodGet,"http://127.0.0.1:8766/api/state",nil));if no.Code!=403{t.Fatal("missing local token accepted")}
}
func TestCTParser(t *testing.T){
 data,_:=json.Marshal([]map[string]string{{"name_value":"sbi-test.example\n*.sbi-test.example","not_before":time.Now().Format("2006-01-02")},{"name_value":"old.example","not_before":"2001-01-01"}})
 fs,e:=certs(data);if e!=nil||len(fs)!=1||fs[0].URL!="https://sbi-test.example/"{t.Fatalf("CT parser: %v %v",fs,e)}
}
func TestURLhausParser(t *testing.T){fs,e:=urlhaus([]byte("# comment\n1,2027-01-01,https://sbi-test.example/,online\n"));if e!=nil||len(fs)!=1{t.Fatalf("URLhaus parser: %v %v",fs,e)}}
