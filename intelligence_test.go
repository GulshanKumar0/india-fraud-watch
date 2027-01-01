package main

import(
 "bytes"
 "encoding/json"
 "io"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
 "context"
)

func TestMultilingualSocialTerms(t *testing.T){
 terms:=defaultSocialTerms()
 for _,s:=range []string{"UPI scam reported","यूपीआई ठगी की शिकायत","ইউপিআই প্রতারণা রিপোর্ট","ইউপিআই প্ৰৱঞ্চনা"}{
  if len(matchTerms(s,terms))==0{t.Errorf("no match for %s",s)}
 }
 if len(matchTerms("normal banking service",terms))!=0{t.Fatal("unrelated text matched")}
 if len(socialIndiaSignals("यूपीआई ठगी",defaults()))==0{t.Fatal("India context missing")}
}
func TestPublicSourcesAndEphemeralSocial(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults()
 a.ingest([]Item{{URL:"https://hdfcbank.example/login"}},"OpenPhish",c)
 if a.collectSocial(srcTelegram,"https://t.me/+invite/1","UPI scam","",c){t.Fatal("private invitation accepted")}
 if a.collectSocial(srcX,"https://external.example/i/web/status/1","UPI scam","",c){t.Fatal("external link accepted")}
 if a.collectSocial(srcFacebook,"https://www.facebook.com/l.php?u=https://example.test","UPI scam","",c){t.Fatal("redirect link accepted")}
 if !a.collectSocial(srcX,"https://x.com/i/web/status/12345","UPI scam https://hdfcbank.example/login","",c){t.Fatal("matching public reference rejected")}
 r:=a.socialSummaryLocked()
 if len(r)!=1||len(r[0].KnownDomains)!=1||len(r[0].IndiaSignals)==0{t.Fatalf("unexpected social lead %+v",r)}
 a.saveLocked();b,_:=os.ReadFile(filepath.Join(a.dir,"state.json"))
 if bytes.Contains(b,[]byte("x.com/i/web/status")){t.Fatal("social data written to persistent state")}
}
type mockTransport func(*http.Request)(*http.Response,error)
func (m mockTransport)RoundTrip(r *http.Request)(*http.Response,error){return m(r)}
func mockJSON(s string)*http.Response{return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(s)),Header:make(http.Header)}}
func TestXPublicOnly(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults();c.SocialOptIn=true;c.Enabled[srcX]=true;c.Keys[srcX]="fixture";c.SocialTerms=[]SocialTerm{{"English","UPI scam"}}
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  if r.URL.Host!="api.x.com"||r.URL.Path!="/2/tweets/search/recent"||r.Header.Get("Authorization")!="Bearer fixture"{t.Fatalf("unexpected request %v",r.URL)}
  return mockJSON(`{"data":[{"id":"1","author_id":"a","text":"UPI scam"},{"id":"2","author_id":"b","text":"UPI scam"},{"id":"3","author_id":"c","text":"UPI scam"}],"includes":{"users":[{"id":"a","protected":false},{"id":"b","protected":true}]},"meta":{"result_count":3}}`),nil
 })}
 a.scanX(context.Background(),c);rows:=a.socialSummaryLocked()
 if len(rows)!=1||!strings.HasSuffix(rows[0].Link,"/1"){t.Fatalf("nonpublic post not rejected %+v",rows)}
}
func TestTelegramPublicAllowlist(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults();c.SocialOptIn=true;c.Enabled[srcTelegram]=true;c.Keys[srcTelegram]="123456789:abcdefghijklmnopqrstuvwxyzABC";c.TelegramChannels=[]string{"publicwatch"}
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  if r.URL.Host!="api.telegram.org"||!strings.HasSuffix(r.URL.Path,"/getUpdates"){t.Fatal("unexpected Telegram request")}
  return mockJSON(`{"ok":true,"result":[{"update_id":1,"channel_post":{"message_id":5,"date":100,"text":"UPI scam","chat":{"type":"channel","username":"publicwatch"}}},{"update_id":2,"channel_post":{"message_id":6,"text":"UPI scam","chat":{"type":"channel","username":"privatewatch"}}},{"update_id":3,"channel_post":{"message_id":7,"text":"UPI scam","chat":{"type":"private","username":"publicwatch"}}}]}`),nil
 })}
 a.scanTelegram(context.Background(),c);rows:=a.socialSummaryLocked();if len(rows)!=1||!strings.HasSuffix(rows[0].Link,"/5")||a.telegramOffset!=4{t.Fatalf("scope or offset failure %+v",rows)}
}
func TestFacebookPublishedPublicOnly(t *testing.T){
 a:=newApp(t.TempDir());c:=defaults();c.SocialOptIn=true;c.Enabled[srcFacebook]=true;c.Keys[srcFacebook]="fixture";c.FacebookPages=[]string{"1234"}
 a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  if r.URL.Host!="graph.facebook.com"||!strings.HasSuffix(r.URL.Path,"/1234/published_posts"){t.Fatal("unexpected Facebook request")}
  return mockJSON(`{"data":[{"message":"UPI scam","permalink_url":"https://www.facebook.com/page/posts/123","privacy":{"value":"EVERYONE"}},{"message":"UPI scam","permalink_url":"https://www.facebook.com/page/posts/456","privacy":{"value":"SELF"}},{"message":"UPI scam","permalink_url":"https://www.facebook.com/page/posts/789"}]}`),nil
 })}
 a.scanFacebook(context.Background(),c);rows:=a.socialSummaryLocked();if len(rows)!=1||!strings.HasSuffix(rows[0].Link,"/123"){t.Fatalf("scope failure %+v",rows)}
}
func TestAPKMetadataOnlyAndLocalHash(t *testing.T){
 h:=strings.Repeat("a",64)
 data:=[]byte(`{"query_status":"ok","data":[{"sha256_hash":"`+h+`","file_name":"hdfc_kyc.apk","file_type":"apk","first_seen":"2026-12-30","signature":"Fixture","tags":["apk"]},{"sha256_hash":"`+strings.Repeat("b",64)+`","file_type":"exe"}]}`)
 records,e:=parseAPKFeed(data,defaults())
 if e!=nil||len(records)!=1||len(records[0].IndiaSignals)==0{t.Fatalf("APK filter: %+v %v",records,e)}
 a:=newApp(t.TempDir());a.saveAPK(records[0]);a.client=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){t.Fatal("local hash attempted external transmission");return nil,nil})}
 body,_:=json.Marshal(map[string]any{"SHA256":h})
 req:=httptest.NewRequest("POST","http://127.0.0.1:8766/api/apk/hash",bytes.NewReader(body));req.Header.Set("X-Local-Token",a.token)
 rec:=httptest.NewRecorder();a.handler().ServeHTTP(rec,req)
 if rec.Code!=200||!strings.Contains(rec.Body.String(),"Provider-listed"){t.Fatal(rec.Body.String())}
}
func TestPassiveInfrastructure(t *testing.T){
 ips,cs,ns,status,e:=parseDNS([]byte(`{"Status":0,"Answer":[{"type":1,"data":"8.8.8.8"},{"type":1,"data":"192.168.1.1"},{"type":1,"data":"100.64.0.1"},{"type":5,"data":"proxy.example."},{"type":2,"data":"ns.example."}]}`))
 if e!=nil||status!=0||len(ips)!=1||ips[0]!="8.8.8.8"||len(cs)!=1||len(ns)!=1{t.Fatalf("DNS parse %v %v %v %v",ips,cs,ns,e)}
 r,e:=parseRouting([]byte(`{"status":"ok","data":{"asns":[15169,"15169"],"prefix":"8.8.8.0/24"}}`),"8.8.8.8")
 if e!=nil||len(r.ASN)!=1||r.ASN[0]!="AS15169"{t.Fatalf("%+v %v",r,e)}
 if _,e=parseRouting([]byte(`{"status":"ok","data":{"asns":[15169],"prefix":"9.9.9.0/24"}}`),"8.8.8.8");e==nil{t.Fatal("mismatching prefix accepted")}
 recs:=[]InfraRecord{{Domain:"a.example",IPs:ips,Updated:now()},{Domain:"b.example",IPs:ips,Updated:now()},{Domain:"old.example",IPs:ips,Updated:time.Now().Add(-72*time.Hour).Format(time.RFC3339)}}
 cl:=clusters(recs);if len(cl)!=1||len(cl[0].Domains)!=2{t.Fatalf("cluster invalid %+v",cl)}
}
func TestUpgradeV3DataAndDefaultNewSources(t *testing.T){
 dir:=t.TempDir();old:=Store{Config:defaults(),Findings:map[string]Finding{"https://hdfcbank.example/":{URL:"https://hdfcbank.example/",Brand:"HDFC Bank",Status:"Reviewed: suspicious"}},References:[]VisualReference{{ID:"a",Brand:"HDFC Bank",Kind:"page",Pixels:[]byte{1,2,3}}},Schema:3}
 old.Config.Keys["VirusTotal"]="private-existing";data,_:=json.Marshal(old);os.WriteFile(filepath.Join(dir,"state.json"),data,0600)
 a:=newApp(dir);back,e:=os.ReadFile(filepath.Join(dir,"state.pre-v10.json"))
 if e!=nil||!bytes.Equal(data,back)||a.store.Config.Keys["VirusTotal"]!="private-existing"||len(a.store.References)!=1||len(a.store.Findings)!=1{t.Fatal("upgrade lost V3 data")}
 for _,n:=range featureSources{if a.store.Config.Enabled[n]{t.Fatalf("new source automatically enabled: %s",n)}}
 a.saveLocked();b:=newApp(dir);if b.store.Schema!=10||len(b.store.References)!=1{t.Fatal("V10 state not retained")}
}
