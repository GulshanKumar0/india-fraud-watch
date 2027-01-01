package main

import (
 "bytes"
 "context"
 "encoding/json"
 "io"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestBreachMetadataOnly(t *testing.T){
 data:=[]byte(`{"client":"private@example.test","victims":[{"id":"fixture-1","victim":"Example Finance","country":"IN","activity":"Financial services","website":"examplefinance.example","discovered":"2026-12-30","group":"Fixture","post_url":"https://private.example/stolen","description":"raw sensitive fixture","screenshot":"https://private.example/image"},{"id":"fixture-2","victim":"Unrelated","country":"US"}]}`)
 v,e:=parseBreachReports(data);if e!=nil||len(v)!=1||v[0].Domain!="examplefinance.example"||!v[0].Finance{t.Fatalf("%+v %v",v,e)}
 b,_:=json.Marshal(v);if bytes.Contains(b,[]byte("private.example"))||bytes.Contains(b,[]byte("raw sensitive"))||bytes.Contains(b,[]byte("private@example")){t.Fatal("unsafe provider payload retained")}
}
func TestAssessmentNoAttributionBoost(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults()
 a.ingest([]Item{{URL:"https://hdfcbank.example/login"},{URL:"https://hdfcbank.example/payment"}},"OpenPhish",c)
 rec:=BreachReport{ID:"fixture",Domain:"hdfcbank.example",Sector:"Financial services",Finance:true}
 a.store.Breaches[rec.ID]=rec
 a.collectSocial(srcX,"https://x.com/i/web/status/123","UPI scam https://hdfcbank.example/login","",c)
 a.mu.Lock();rows:=a.assessmentsLocked();a.mu.Unlock()
 if len(rows)!=1||rows[0].EvidenceCount!=2||rows[0].BreachLinks!=1||rows[0].SocialLinks!=1{t.Fatalf("unexpected grouping %+v",rows)}
 if rows[0].Priority!=a.store.Findings["https://hdfcbank.example/login"].Score&&rows[0].Priority!=a.store.Findings["https://hdfcbank.example/payment"].Score{t.Fatal("unverified overlap boosted risk")}
 for k,f:=range a.store.Findings{f.Status="Reviewed: benign";a.store.Findings[k]=f}
 a.mu.Lock();rows=a.assessmentsLocked();a.mu.Unlock();if !rows[0].ReviewedBenign||rows[0].Priority!=0{t.Fatal("analyst review ignored")}
}
func TestAISummaryAggregateOnly(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults();c.Keys[srcAI]="mock-key"
 row:=Assessment{Domain:"secret-victim.example",Brand:"private brand",Category:"Payment impersonation",Priority:72,EvidenceCount:4,SourceCount:2,Reasons:[]string{"private case detail"}}
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  if r.URL.String()!="https://api.openai.com/v1/responses"||r.Header.Get("Authorization")!="Bearer mock-key"{t.Fatal("unexpected AI destination")}
  data,_:=io.ReadAll(r.Body)
  for _,private:=range []string{"secret-victim","private brand","private case detail","mock-key"}{if bytes.Contains(data,[]byte(private)){t.Fatalf("unexpected private content: %s",private)}}
  if !bytes.Contains(data,[]byte(`"store":false`))||!bytes.Contains(data,[]byte("heuristic_priority")){t.Fatal("incorrect AI request")}
  return mockJSON(`{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Review the supplied signals."}]}]}`),nil
 })}
 s,e:=a.aiSummary(context.Background(),row,c,"Hindi");if e!=nil||!strings.Contains(s,"Review"){t.Fatalf("%s %v",s,e)}
}
func postFinal(t *testing.T,a *App,path string,payload map[string]any)*httptest.ResponseRecorder{
 t.Helper();b,_:=json.Marshal(payload);req:=httptest.NewRequest("POST","http://127.0.0.1:8766/api/"+path,bytes.NewReader(b));req.Header.Set("X-Local-Token",a.token);rec:=httptest.NewRecorder();a.handler().ServeHTTP(rec,req);return rec
}
func TestCaseSnapshotAndPersistence(t *testing.T){
 dir:=t.TempDir();a:=newApp(dir);a.ingest([]Item{{URL:"https://hdfcbank.example/login?secret=abc"}},"OpenPhish",defaults())
 res:=postFinal(t,a,"case",map[string]any{"Action":"create","Title":"Review observed lead"})
 if res.Code!=200{t.Fatal(res.Body.String())};var c CaseRecord;if json.Unmarshal(res.Body.Bytes(),&c)!=nil||c.ID==""{t.Fatal("case missing ID")}
 res=postFinal(t,a,"case",map[string]any{"Action":"attach","ID":c.ID,"Kind":"URL","Ref":"hxxps://hdfcbank[.]example/login?secret=abc"})
 if res.Code!=200{t.Fatal(res.Body.String())};json.Unmarshal(res.Body.Bytes(),&c)
 if len(c.Evidence)!=1||strings.Contains(c.Evidence[0].Reference,"secret=")||c.Evidence[0].SHA256!=c.Evidence[0].hash(){t.Fatalf("invalid snapshot %+v",c)}
 res=postFinal(t,a,"case",map[string]any{"Action":"note","ID":c.ID,"Note":"Verified reference remains a lead"});if res.Code!=200{t.Fatal(res.Body.String())}
 res=postFinal(t,a,"case",map[string]any{"Action":"status","ID":c.ID,"Status":"In review"});if res.Code!=200{t.Fatal(res.Body.String())}
 b:=newApp(dir);if b.store.Cases[c.ID].Status!="In review"||len(b.store.Cases[c.ID].Timeline)!=4{t.Fatal("case not retained")}
 b.mu.Lock();name,e:=b.createBackupLocked();b.mu.Unlock();if e!=nil{t.Fatal(e)};data,e:=os.ReadFile(filepath.Join(dir,name));var restored Store
 if e!=nil||json.Unmarshal(data,&restored)!=nil||len(restored.Cases)!=1{t.Fatal("backup verification failed")}
}
func TestManualReportRejectsOnionAndPrivate(t *testing.T){
 a:=newApp(t.TempDir())
 p:=map[string]any{"Organization":"Example Finance","Sector":"Financial services","Reported":time.Now().UTC().Format("2006-01-02"),"Reference":"https://hidden.onion/posts","Public":true}
 if r:=postFinal(t,a,"breaches/add",p);r.Code!=400{t.Fatal("onion advisory accepted")}
 p["Reference"]="https://public-advisory.example/report?token=secret";p["Public"]=false
 if r:=postFinal(t,a,"breaches/add",p);r.Code!=400{t.Fatal("nonpublic advisory accepted")}
 p["Public"]=true
 if r:=postFinal(t,a,"breaches/add",p);r.Code!=200{t.Fatal(r.Body.String())}
 for _,r:=range a.store.Breaches{if strings.Contains(r.Reference,"token="){t.Fatal("sensitive query retained")}}
}
func TestAggregateAlertDedup(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults();c.Enabled[srcAlerts]=true;c.AlertOptIn=true;c.AlertChat="12345";c.Keys[srcAlerts]="123456789:abcdefghijklmnopqrstuvwxyzABC"
 count:=0;a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  count++;if r.URL.Host!="api.telegram.org"||!strings.HasSuffix(r.URL.Path,"/sendMessage"){t.Fatal("unexpected Telegram destination")}
  b,_:=io.ReadAll(r.Body);if bytes.Contains(b,[]byte("sensitive.example"))||bytes.Contains(b,[]byte("https://"))||!bytes.Contains(b,[]byte("12345"))||!bytes.Contains(b,[]byte("1 previously unalerted")){t.Fatalf("unexpected alert payload %s",b)}
  return mockJSON(`{"ok":true}`),nil
 })}
 rows:=[]Assessment{{Domain:"sensitive.example",Priority:80,LastSeen:now()}}
 a.sendCycleAlert(context.Background(),c,rows);a.sendCycleAlert(context.Background(),c,rows)
 if count!=1||len(a.store.Alerted)!=1{t.Fatal("duplicate or missing alert")}
}
func TestV7MigrationFinal(t *testing.T){
 dir:=t.TempDir();h:=strings.Repeat("a",64);s:=Store{Schema:7,Config:defaults(),APKs:map[string]APKLead{h:{SHA256:h,Name:"Test metadata"}},Infrastructure:map[string]InfraRecord{"fixture.example":{Domain:"fixture.example",IPs:[]string{"8.8.8.8"}}}}
 s.Config.Keys["VirusTotal"]="old-private-key"
 data,_:=json.Marshal(s);os.WriteFile(filepath.Join(dir,"state.json"),data,0600)
 a:=newApp(dir);back,e:=os.ReadFile(filepath.Join(dir,"state.pre-v10.json"))
 if e!=nil||!bytes.Equal(back,data)||len(a.store.APKs)!=1||len(a.store.Infrastructure)!=1||a.store.Config.Keys["VirusTotal"]!="old-private-key"{t.Fatal("V7 data was not retained")}
 for _,n:=range finalSources{if a.store.Config.Enabled[n]{t.Fatal("new external connector activated by upgrade")}}
 a.saveLocked();if a.store.Schema!=10{t.Fatal("schema was not advanced")}
}
