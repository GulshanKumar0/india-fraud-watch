package main
import(
 "bytes"
 "encoding/base64"
 "encoding/json"
 "image"
 "image/color"
 "image/png"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)
func TestLookalikeObserved(t *testing.T){
 for _,tc:=range []struct{url string; want bool}{
  {"https://hdfcbnak.example/login",true},
  {"https://hdfc.bank.in/",false},
  {"https://unrelated.example/",false},
  {"http://bad..example/",false},
 }{
  _,_,brand,reason,got:=classifyEvidence(Item{URL:tc.url},defaults().Brands)
  if got!=tc.want{t.Errorf("%s got %v",tc.url,got)}
  if got&&(!strings.Contains(brand,"HDFC")||!strings.Contains(reason,"one edit")){t.Errorf("unexpected match %s %s",brand,reason)}
 }
}
func TestRDAPCandidates(t *testing.T){
 got:=strings.Join(rdapCandidates("portal.demo.co.in"),",")
 if got!="portal.demo.co.in,demo.co.in"{t.Fatal(got)}
 if len(rdapCandidates("co.in"))!=0{t.Fatal("public suffix was searched")}
}
func TestArchiveParser(t *testing.T){
 now:=time.Now().UTC().Format(time.RFC3339)
 data:=[]byte(`{"results":[{"task":{"uuid":"12345678-1234-1234-1234-123456789012","visibility":"public","time":"`+now+`"},"page":{"url":"https://fake.example/login","title":"HDFC Bank Login"}},{"task":{"uuid":"12345678-1234-1234-1234-123456789012","visibility":"private","time":"`+now+`"},"page":{"url":"https://fake.example","title":"Private"}}]}`)
 scans,e:=parseArchive(data);if e!=nil||len(scans)!=1{t.Fatalf("%v %v",scans,e)}
 a:=newApp(t.TempDir());a.ingest([]Item{{URL:scans[0].URL,Target:scans[0].Title}},"urlscan archive",defaults())
 a.recordArchive(scans[0].URL,scans[0],"Page fingerprint 90% — lead only")
 f:=a.store.Findings[scans[0].URL]
 if f.Brand!="HDFC Bank"||f.Verification["Archived scan UUID"]==""||!strings.Contains(strings.Join(f.Reasons,";"),"Login/verification"){t.Fatalf("%+v",f)}
 if f.Score>=70{t.Fatal("archive alone was treated as verified fraud")}
}
func TestMigration(t *testing.T){
 dir:=t.TempDir()
 old:=`{"config":{"brands":[{"name":"Legacy","terms":["legacy"],"official":["legacy.example"]}],"keys":{"VirusTotal":"old-key"},"enabled":{"crt.sh":true},"interval":60,"enrich":false},"findings":{"https://sample.example/":{"url":"https://sample.example/","brand":"Legacy","status":"Reviewed: suspicious"}}}`
 os.WriteFile(filepath.Join(dir,"state.json"),[]byte(old),0600)
 a:=newApp(dir)
 got,e:=os.ReadFile(filepath.Join(dir,"state.pre-v10.json"));if e!=nil||string(got)!=old{t.Fatal("missing backup",e)}
 if a.store.Config.Keys["VirusTotal"]!="old-key"||a.store.Config.Enabled["urlscan archive"]||len(a.store.Findings)!=1||a.store.Findings["https://sample.example/"].Status!="Reviewed: suspicious"{t.Fatal("V1 migration lost data")}
 a.saveLocked();b:=newApp(dir);if b.store.Schema!=10||len(b.store.Findings)!=1{t.Fatal("V10 state not retained")}
}
func TestVisualReferenceAndCompare(t *testing.T){
 im:=image.NewRGBA(image.Rect(0,0,48,48))
 for y:=0;y<48;y++{for x:=0;x<48;x++{c:=color.RGBA{255,255,255,255};if x>15&&y<32{c=color.RGBA{10,30,150,255}};im.Set(x,y,c)}}
 var buf bytes.Buffer;if e:=png.Encode(&buf,im);e!=nil{t.Fatal(e)}
 data:=base64.StdEncoding.EncodeToString(buf.Bytes())
 a:=newApp(t.TempDir());a.ingest([]Item{{URL:"https://hdfcbank.example/login"}},"OpenPhish",defaults())
 post:=func(path string,payload map[string]string)*httptest.ResponseRecorder{
  body,_:=json.Marshal(payload);req:=httptest.NewRequest("POST","http://127.0.0.1:8766/api/"+path,bytes.NewReader(body));req.Header.Set("X-Local-Token",a.token)
  rec:=httptest.NewRecorder();a.handler().ServeHTTP(rec,req);return rec
 }
 rec:=post("visual/reference",map[string]string{"Brand":"HDFC Bank","Kind":"page","Label":"Test fixture","Image":data})
 if rec.Code!=200{t.Fatal(rec.Body.String())}
 rec=post("visual/compare",map[string]string{"URL":"hxxps://hdfcbank[.]example/login","Image":data})
 if rec.Code!=200||!strings.Contains(rec.Body.String(),"100%"){t.Fatal(rec.Body.String())}
 if len(a.store.References)!=1||len(a.store.References[0].Pixels)!=pixelSide*pixelSide*3{t.Fatal("fingerprint not stored correctly")}
 if _,e:=decodeImage([]byte("not image"));e==nil{t.Fatal("non-image accepted")}
}
func TestArchivedFormSummary(t *testing.T){
 data:=[]byte(`<html><script>var f='<input type="password">';</script><form action="https://fake.example"><input type="text" name="otp" value="123456"><input autocomplete="cc-number" value="secret"><input type="password" value="private"></form></html>`)
 result,e:=archivedFormSummary(data);if e!=nil||!strings.Contains(result,"1 form tags; 3 field tags; password field: true; OTP field hint: true; payment field hint: true")||strings.Contains(result,"private")||strings.Contains(result,"123456"){t.Fatalf("%v %s",e,result)}
}
