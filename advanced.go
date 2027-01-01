package main

import (
 "bytes"
 "context"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "html"
 "image"
 "image/color"
 _ "image/jpeg"
 _ "image/png"
 "math"
 "net/http"
 "net/url"
 "regexp"
 "strings"
 "time"
)

// Domain similarity is evaluated only on observed indicators. No generated
// lookalike domain is registered, probed, or sent to an external service.
func distance(a,b string) int {
 if len(a)>64 || len(b)>64 {return 99}
 d:=make([][]int,len(a)+1)
 for i:=range d {d[i]=make([]int,len(b)+1); d[i][0]=i}
 for j:=0;j<=len(b);j++ {d[0][j]=j}
 for i:=1;i<=len(a);i++ {for j:=1;j<=len(b);j++ {
  cost:=0;if a[i-1]!=b[j-1]{cost=1}
  d[i][j]=min(d[i-1][j]+1,d[i][j-1]+1,d[i-1][j-1]+cost)
  if i>1&&j>1&&a[i-1]==b[j-2]&&a[i-2]==b[j-1]{d[i][j]=min(d[i][j],d[i-2][j-2]+1)}
 }}
 return d[len(a)][len(b)]
}
func lookalike(host string,b Brand)bool{
 for _,t:=range b.Terms {
  term:=compact(t);if len(term)<5||len(term)>32{continue}
  for _,label:=range strings.Split(host,".") {
   for _,part:=range append(strings.Split(label,"-"),compact(label)){
    v:=compact(part);if v==term||len(v)<4||len(v)>33||strings.HasPrefix(label,"xn--"){continue}
    if distance(v,term)==1{return true}
   }
  }
 };return false
}
func classifyEvidence(item Item,brands []Brand)(raw,h,brand,reason string,ok bool){
 raw,h,ok=validURL(item.URL);if !ok{return "","","","",false}
 for _,b:=range brands{if official(h,b){return "","","","",false}}
 u,_:=url.Parse(raw)
 for _,b:=range brands{for _,t:=range b.Terms{
  if containsTerm(h,t)||containsTerm(u.Path,t)||containsTerm(item.Target,t){return raw,h,b.Name,"Brand term matched outside configured official domains",true}
 }}
 for _,b:=range brands{if lookalike(h,b){return raw,h,b.Name,"Observed hostname resembles a configured brand (one edit or transposition)",true}}
 return "","","","",false
}

var wordPattern=regexp.MustCompile(`[a-z0-9]+`)
func pageSignals(s string)[]string {
 var out []string
 words:=map[string]bool{}
 for _,w:=range wordPattern.FindAllString(strings.ToLower(s),-1){words[w]=true}
 for _,w:=range []string{"login","signin","password","otp","kyc","verify","verification","netbanking","credential","credentials"}{
  if words[w]{out=append(out,"Login/verification wording observed (not proof of a credential form)");break}
 }
 for _,w:=range []string{"payment","payments","upi","pay","transfer","refund","checkout","wallet"}{
  if words[w]{out=append(out,"Payment-related wording observed (not proof of a payment form)");break}
 }
 return out
}
func domainSignals(host string)[]string{
 var out []string
 if strings.Contains(host,"xn--"){out=append(out,"Punycode hostname: manual international-domain review recommended")}
 if strings.Count(host,".")>=3{out=append(out,"Multiple hostname labels; review possible misleading subdomain")}
 return out
}
func validHostname(h string)bool{
 if len(h)>253||!strings.Contains(h,"."){return false}
 for _,p:=range strings.Split(h,"."){if len(p)==0||len(p)>63||p[0]=='-'||p[len(p)-1]=='-'{return false};for _,c:=range p{if !(c>='a'&&c<='z'||c>='0'&&c<='9'||c=='-'){return false}}};return true
}

// Try exact observed host first; then parent names only after a 404.
// Multi-label public suffixes covered here are common Indian/other suffixes,
// not a complete public suffix list. Stop before likely suffixes.
func rdapCandidates(host string)[]string {
 p:=strings.Split(host,".");if len(p)<2{return nil}
 minLabels:=2
 suffix:=strings.Join(p[len(p)-2:],".")
 switch suffix{case "co.in","net.in","org.in","firm.in","gen.in","ind.in","ac.in","edu.in","res.in","gov.in","mil.in","bank.in","fin.in","co.uk","org.uk","com.au","co.nz":minLabels=3}
 if len(p)<minLabels{return nil}
 start:=max(0,len(p)-6)
 var out []string
 for i:=start;i<=len(p)-minLabels;i++ {out=append(out,strings.Join(p[i:],"."))}
 return out
}

type ArchivedScan struct{
 UUID string
 Title string
 URL string
 Time string
}
var uuidPattern=regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
func parseArchive(data []byte)([]ArchivedScan,error){
 var v struct{Results []struct{
  Task struct{UUID string; Time string; Visibility string}
  Page struct{URL string; Title string}
 }}
 if json.Unmarshal(data,&v)!=nil||v.Results==nil{return nil,errors.New("invalid archived search response")}
 var out []ArchivedScan
 for _,r:=range v.Results{
  if r.Task.Visibility!="public"||!uuidPattern.MatchString(r.Task.UUID){continue}
  if _,_,ok:=validURL(r.Page.URL);!ok{continue}
  t,err:=time.Parse(time.RFC3339,r.Task.Time);if err!=nil||t.Before(time.Now().AddDate(0,0,-30))||t.After(time.Now().Add(time.Hour)){continue}
  title:=r.Page.Title;if len(title)>240{title=title[:240]}
  out=append(out,ArchivedScan{r.Task.UUID,title,r.Page.URL,r.Task.Time})
 }
 return out,nil
}
// Only retrieve historical scans; do not submit URLs or rerun scans.
func (a *App) scanArchive(ctx context.Context,c Config){
 const n="urlscan archive"
 if !c.Enabled[n]{a.health(n,"Disabled","Enable archive search in settings",0);return}
 if c.Keys[n]==""{a.health(n,"Key required","Enter an authorized urlscan API key",0);return}
 if !a.eligible(n,6*time.Hour){return}
 a.health(n,"Running","Searching historical public page reports",0);a.fetched(n)
 good,bad,matches,checked,visualFailures,formsChecked,formsFailed:=0,0,0,0,0,0,0
 headers:=map[string]string{"api-key":c.Keys[n]}
 seen:=map[string]bool{}
 for _,b:=range c.Brands{
  if ctx.Err()!=nil{return}
  var q []string
  terms:=append([]string{b.Name},b.Terms...)
  for _,term:=range terms{
   t:=strings.Join(wordPattern.FindAllString(strings.ToLower(term),-1)," ")
   if len(t)<3||len(t)>60{continue}
   q=appendOnce(q,`page.title:"`+t+`"`)
   if len(q)>=4{break}
  }
  if len(q)==0{continue}
  u:="https://urlscan.io/api/v1/search?size=50&q="+url.QueryEscape("("+strings.Join(q," OR ")+") AND date:>now-30d")
  data,code,e:=request(ctx,a.client,"GET",u,nil,headers)
  if e!=nil{bad++;if code==429||code==401||code==403{break};if !pause(ctx,2*time.Second){return};continue}
  scans,e:=parseArchive(data);if e!=nil{bad++;continue};good++
  for _,s:=range scans{
   if seen[s.UUID]{continue};seen[s.UUID]=true
   raw,_,brand,_,ok:=classifyEvidence(Item{URL:s.URL,Target:s.Title},c.Brands)
   if !ok{continue}
   a.ingest([]Item{{URL:raw,Target:s.Title}},n,c);matches++
   var visual string
   if checked<10 && c.Visual && len(a.referencesFor(brand))>0 && a.needsArchiveVisual(raw,s.UUID) {
    checked++
    data,_,err:=request(ctx,a.client,"GET","https://urlscan.io/screenshots/"+s.UUID+".png",nil,headers)
    if err==nil{visual,err=a.compareVisual(brand,data)}
    if err!=nil{visualFailures++}
   }
   a.recordArchive(raw,s,visual)
   if formsChecked<10 && c.ArchiveForms && a.needsArchiveForm(raw,s.UUID,s.Time){
    formsChecked++
    data,_,err:=request(ctx,a.client,"GET","https://urlscan.io/dom/"+s.UUID+"/",nil,headers)
    if err==nil{
     var summary string
     summary,err=archivedFormSummary(data)
     if err==nil{a.recordArchiveForm(raw,s,summary)}
    }
    if err!=nil{formsFailed++}
   }
  }
  if !pause(ctx,2*time.Second){return}
 }
 detail:=fmt.Sprintf("%d queries succeeded, %d failed; %d matching reports; %d image checks (%d failed); %d form checks (%d failed)",good,bad,matches,checked,visualFailures,formsChecked,formsFailed)
 state:="Connected";if good==0&&bad>0{state="Error"}else if bad>0||visualFailures>0||formsFailed>0{state="Partial"}
 a.health(n,state,detail,matches)
}
func (a *App) needsArchiveVisual(raw,uuid string)bool{
 a.mu.Lock();defer a.mu.Unlock();f:=a.store.Findings[raw]
 return f.Verification["Visual archive UUID"]!=uuid
}
func (a *App) recordArchive(raw string,s ArchivedScan,visual string){
 a.mu.Lock();defer a.mu.Unlock()
 f,ok:=a.store.Findings[raw];if !ok{return}
 if f.Verification==nil{f.Verification=map[string]string{}}
 if old,err:=time.Parse(time.RFC3339,f.Verification["Archive observation UTC"]);err==nil{if fresh,e:=time.Parse(time.RFC3339,s.Time);e==nil&&fresh.Before(old){return}}
 f.Verification["Archived scan UUID"]=s.UUID
 f.Verification["Archive observation UTC"]=s.Time
 f.Verification["Archived title"]=defang(s.Title)
 for _,r:=range pageSignals(s.Title+" "+raw){f.Reasons=appendOnce(f.Reasons,r)}
 if visual!=""{f.Verification["Visual similarity"]=visual;f.Verification["Visual archive UUID"]=s.UUID}
 f.Score=score(f);a.store.Findings[raw]=f;a.saveLocked()
}

// References contain only a small RGB fingerprint of analyst-supplied PNG/JPEGs,
// rather than retaining source images. Full-page and logo comparisons use
// bounded image sampling; no HTML or active content is rendered.
type VisualReference struct{
 ID string `json:"id"`
 Brand string `json:"brand"`
 Kind string `json:"kind"`
 Label string `json:"label"`
 Aspect float64 `json:"aspect"`
 Pixels []byte `json:"pixels,omitempty"`
}
const pixelSide=12
func decodeImage(data []byte)(image.Image,error){
 if len(data)==0||len(data)>8<<20{return nil,errors.New("image must be PNG/JPEG and at most 8 MB")}
 cfg,_,err:=image.DecodeConfig(bytes.NewReader(data))
 if err!=nil||cfg.Width<12||cfg.Height<12||cfg.Width>5000||cfg.Height>5000||int64(cfg.Width)*int64(cfg.Height)>12000000{return nil,errors.New("invalid image or dimensions outside 12–5000 px / 12 MP")}
 im,_,e:=image.Decode(bytes.NewReader(data));if e!=nil{return nil,errors.New("cannot decode image")};return im,nil
}
func fingerprint(im image.Image,r image.Rectangle)[]byte{
 p:=make([]byte,0,pixelSide*pixelSide*3)
 for y:=0;y<pixelSide;y++{for x:=0;x<pixelSide;x++{
  // Four-point sampling reduces isolated-pixel and compression noise.
  var rr,gg,bb int
  for sy:=0;sy<2;sy++{for sx:=0;sx<2;sx++{
   xx:=r.Min.X+(4*x+2*sx+1)*r.Dx()/(4*pixelSide);yy:=r.Min.Y+(4*y+2*sy+1)*r.Dy()/(4*pixelSide)
   v:=color.NRGBAModel.Convert(im.At(xx,yy)).(color.NRGBA)
   alpha:=int(v.A);rr+=(int(v.R)*alpha+255*(255-alpha))/255;gg+=(int(v.G)*alpha+255*(255-alpha))/255;bb+=(int(v.B)*alpha+255*(255-alpha))/255
  }}
  p=append(p,byte(rr/4),byte(gg/4),byte(bb/4))
 }}
 return p
}
func similarity(a,b []byte)int{
 if len(a)!=pixelSide*pixelSide*3||len(a)!=len(b){return 0}
 var diff int
 for i,v:=range a{diff+=int(math.Abs(float64(int(v)-int(b[i]))))}
 return 100-(100*diff)/(255*len(a))
}
func distinctive(p []byte)bool{
 if len(p)==0{return false};lo,hi:=255,0
 for i:=0;i+2<len(p);i+=3{v:=(int(p[i])+int(p[i+1])+int(p[i+2]))/3;lo=min(lo,v);hi=max(hi,v)}
 return hi-lo>=45
}
func logoSimilarity(im image.Image,ref VisualReference)int{
 r:=im.Bounds();best:=0
 // Search bounded tiles at different logo sizes; a crop match is a weak signal.
 for _,frac:=range []float64{.10,.18,.26,.38,.52}{
  w:=int(float64(r.Dx())*frac);h:=int(float64(w)/ref.Aspect)
  if w<12||h<12||w>r.Dx()||h>r.Dy(){continue}
  stepX:=max(1,w/2,r.Dx()/24);stepY:=max(1,h/2,r.Dy()/20)
  for y:=r.Min.Y;y+h<=r.Max.Y;y+=stepY{for x:=r.Min.X;x+w<=r.Max.X;x+=stepX{
   p:=fingerprint(im,image.Rect(x,y,x+w,y+h));if !distinctive(p){continue};best=max(best,similarity(p,ref.Pixels))
  }}
 }
 return best
}
func compareReferences(im image.Image,refs []VisualReference)string{
 if len(refs)==0{return "No reference configured"}
 full:=fingerprint(im,im.Bounds());bestPage,bestLogo:=-1,-1
 for _,ref:=range refs{
  if ref.Kind=="page"{bestPage=max(bestPage,similarity(full,ref.Pixels))}
  if ref.Kind=="logo"&&ref.Aspect>0&&ref.Aspect<=20{bestLogo=max(bestLogo,logoSimilarity(im,ref))}
 }
 var results []string
 if bestPage>=0{results=append(results,fmt.Sprintf("Page fingerprint %d%%",bestPage))}
 if bestLogo>=0{results=append(results,fmt.Sprintf("Approximate logo tile %d%%",bestLogo))}
 if len(results)==0{return "No usable reference configured"}
 return strings.Join(results,"; ")+" — visual lead only, not proof"
}
func (a *App) referencesFor(brand string)[]VisualReference{
 a.mu.Lock();defer a.mu.Unlock();var out []VisualReference
 for _,r:=range a.store.References{if r.Brand==brand{out=append(out,r)}}
 return out
}
func (a *App) compareVisual(brand string,data []byte)(string,error){
 im,e:=decodeImage(data);if e!=nil{return "",e};return compareReferences(im,a.referencesFor(brand)),nil
}
func decodeUpload(s string)([]byte,error){
 // Accept raw base64 or browser-generated data URL; reject other schemes/types.
 if strings.HasPrefix(s,"data:"){i:=strings.Index(s,",");if i<0||!(strings.HasPrefix(s,"data:image/png;base64,")||strings.HasPrefix(s,"data:image/jpeg;base64,")){return nil,errors.New("PNG/JPEG only")};s=s[i+1:]}
 if len(s)>12<<20{return nil,errors.New("image too large")}
 b,e:=base64.StdEncoding.DecodeString(s);if e!=nil{return nil,errors.New("invalid base64 image")};return b,nil
}

func (a *App) invalidateVisualLocked(brand string){
 for k,f:=range a.store.Findings{if f.Brand==brand&&f.Verification!=nil{delete(f.Verification,"Visual archive UUID");delete(f.Verification,"Visual similarity");a.store.Findings[k]=f}}
}
func (a *App) referenceSummariesLocked()[]VisualReference{
 out:=[]VisualReference{};for _,r:=range a.store.References{r.Pixels=nil;out=append(out,r)};return out
}
func (a *App) registerVisualRoutes(mux *http.ServeMux){
 mux.HandleFunc("/api/visual/reference",func(w http.ResponseWriter,r *http.Request){
  var x struct{Brand,Kind,Label,Image string}
  if json.NewDecoder(r.Body).Decode(&x)!=nil||len(x.Label)>80||len(x.Label)==0||(x.Kind!="page"&&x.Kind!="logo"){
   writeJSON(w,400,map[string]string{"error":"Select a brand, a label, and PNG/JPEG reference type."});return
  }
  b,e:=decodeUpload(x.Image);if e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return}
  im,e:=decodeImage(b);if e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return}
  fp:=fingerprint(im,im.Bounds())
  aspect:=float64(im.Bounds().Dx())/float64(im.Bounds().Dy())
  if !distinctive(fp)||aspect>20||aspect<.05{writeJSON(w,400,map[string]string{"error":"Choose a distinctive screenshot or tightly cropped logo."});return}
  a.mu.Lock();defer a.mu.Unlock()
  if a.running||a.readOnly{writeJSON(w,409,map[string]string{"error":"Stop monitoring and ensure the local state is writable first."});return}
  exists:=false;for _,b:=range a.store.Config.Brands{if b.Name==x.Brand{exists=true}}
  if !exists||len(a.store.References)>=60{writeJSON(w,400,map[string]string{"error":"Unknown brand or maximum 60 reference images reached."});return}
  ref:=VisualReference{ID:fmt.Sprintf("%d",time.Now().UnixNano()),Brand:x.Brand,Kind:x.Kind,Label:x.Label,Aspect:aspect,Pixels:fp}
  a.store.References=append(a.store.References,ref);a.invalidateVisualLocked(ref.Brand);a.saveLocked()
  writeJSON(w,200,map[string]bool{"saved":true})
 })
 mux.HandleFunc("/api/visual/delete",func(w http.ResponseWriter,r *http.Request){
  var x struct{ID string};if json.NewDecoder(r.Body).Decode(&x)!=nil{writeJSON(w,400,map[string]string{"error":"Invalid reference ID"});return}
  a.mu.Lock();defer a.mu.Unlock();if a.running||a.readOnly{writeJSON(w,409,map[string]string{"error":"Stop monitoring first; state must be writable."});return}
  for i,v:=range a.store.References{if v.ID==x.ID{a.store.References=append(a.store.References[:i],a.store.References[i+1:]...);a.invalidateVisualLocked(v.Brand);a.saveLocked();writeJSON(w,200,map[string]bool{"deleted":true});return}}
  writeJSON(w,404,map[string]string{"error":"Reference not found"})
 })
 mux.HandleFunc("/api/visual/compare",func(w http.ResponseWriter,r *http.Request){
  var x struct{URL,Image string};if json.NewDecoder(r.Body).Decode(&x)!=nil{writeJSON(w,400,map[string]string{"error":"Select a finding and a PNG/JPEG image."});return}
  a.mu.Lock()
  var f Finding;found:=false
  for _,v:=range a.store.Findings{if defang(v.URL)==x.URL{f=v;found=true;break}}
  ro:=a.readOnly;a.mu.Unlock()
  if ro||!found{writeJSON(w,400,map[string]string{"error":"Select an existing finding in writable local state."});return}
  if len(a.referencesFor(f.Brand))==0{writeJSON(w,400,map[string]string{"error":"Add a genuine reference for this brand before comparing."});return}
  b,e:=decodeUpload(x.Image);if e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return}
  result,e:=a.compareVisual(f.Brand,b);if e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return}
  a.mu.Lock();defer a.mu.Unlock();f=a.store.Findings[f.URL];if f.Verification==nil{f.Verification=map[string]string{}}
  f.Verification["Analyst screenshot comparison"]=result
  f.Verification["Analyst comparison UTC"]=now();a.store.Findings[f.URL]=f;a.saveLocked()
  writeJSON(w,200,map[string]string{"result":result})
 })
}

// Parse bounded, historical DOM snapshots as inert text. No scripts are executed,
// no forms submitted, and input values, form actions and raw HTML are discarded.
// This is deliberately a conservative heuristic, not a general HTML parser.
var excludedMarkup=regexp.MustCompile(`(?is)<!--.*?-->|<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>`)
var formTag=regexp.MustCompile(`(?is)<(form|input|select|textarea)\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
var formAttr=regexp.MustCompile(`(?is)\s+(type|name|id|autocomplete)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
func archivedFormSummary(data []byte)(string,error){
 if len(data)==0||len(data)>2<<20{return "",errors.New("archive DOM is empty or exceeds 2 MB")}
 doc:=excludedMarkup.ReplaceAllString(string(data),"")
 if !strings.Contains(strings.ToLower(doc),"<html")&&!strings.Contains(strings.ToLower(doc),"<form"){return "",errors.New("response not recognized as archived HTML")}
 forms,fields,password,otp,payment:=0,0,false,false,false
 for _,tag:=range formTag.FindAllStringSubmatch(doc,5000){
  if strings.EqualFold(tag[1],"form"){forms++;continue};fields++
  for _,attr:=range formAttr.FindAllStringSubmatch(tag[0],20){
   v:=strings.ToLower(html.UnescapeString(attr[2]+attr[3]+attr[4]))
   k:=strings.ToLower(attr[1]);term:=compact(v)
   if (k=="type"&&v=="password")||(k=="autocomplete"&&(v=="current-password"||v=="new-password")){password=true}
   if term=="otp"||term=="onetimecode"||term=="verificationcode"{otp=true}
   if strings.HasPrefix(v,"cc-")||term=="cardnumber"||term=="creditcardnumber"||term=="upiid"||term=="cvv"{payment=true}
  }
 }
 return fmt.Sprintf("%d form tags; %d field tags; password field: %t; OTP field hint: %t; payment field hint: %t. Archived markup only; not a fraud verdict.",forms,fields,password,otp,payment),nil
}
func (a *App) needsArchiveForm(raw,uuid,date string)bool{
 a.mu.Lock();defer a.mu.Unlock();f:=a.store.Findings[raw]
 return f.Verification["Archived scan UUID"]==uuid&&f.Verification["Form archive UUID"]!=uuid
}
func (a *App) recordArchiveForm(raw string,s ArchivedScan,summary string){
 a.mu.Lock();defer a.mu.Unlock()
 f,ok:=a.store.Findings[raw];if !ok||f.Verification["Archived scan UUID"]!=s.UUID{return}
 f.Verification["Archived form evidence"]=summary;f.Verification["Form archive UUID"]=s.UUID
 a.store.Findings[raw]=f;a.saveLocked()
}
