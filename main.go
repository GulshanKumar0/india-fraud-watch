package main

import (
 "archive/zip"
 "bytes"
 "compress/bzip2"
 "context"
 "crypto/rand"
 "encoding/base64"
 "encoding/csv"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "sort"
 "strconv"
 "strings"
 "sync"
 "time"
 _ "embed"
)

//go:embed dashboard.html
var dashboard string
const version="10.1.3"
const maxBody=64<<20
const openPhishFeedURL="https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
type Brand struct { Name string `json:"name"`; Terms []string `json:"terms"`; Official []string `json:"official"` }
type Config struct { Brands []Brand `json:"brands"`; Keys map[string]string `json:"keys"`; Enabled map[string]bool `json:"enabled"`; Interval int `json:"interval"`; Enrich bool `json:"enrich"`; Visual bool `json:"visual"`; ArchiveForms bool `json:"archiveForms"`; SocialOptIn bool `json:"socialOptIn"`; SocialTerms []SocialTerm `json:"socialTerms"`; TelegramChannels []string `json:"telegramChannels"`; FacebookPages []string `json:"facebookPages"`; AIOptIn bool `json:"aiOptIn"`; AIModel string `json:"aiModel"`; AlertOptIn bool `json:"alertOptIn"`; AlertChat string `json:"alertChat"` }
type Finding struct { URL string `json:"url"`; Domain string `json:"domain"`; Brand string `json:"brand"`; Sources []string `json:"sources"`; Reasons []string `json:"reasons"`; Score int `json:"score"`; First string `json:"first"`; Last string `json:"last"`; Verification map[string]string `json:"verification"`; Status string `json:"status"` }
type Health struct { State string `json:"state"`; Detail string `json:"detail"`; Last string `json:"last"`; Count int `json:"count"` }
type Store struct { Config Config `json:"config"`; Findings map[string]Finding `json:"findings"`; Health map[string]Health `json:"health"`; LastRun string `json:"lastRun"`; LastFetch map[string]time.Time `json:"lastFetch"`; VTDay string `json:"vtDay"`; VTCount int `json:"vtCount"`; References []VisualReference `json:"references,omitempty"`; Schema int `json:"schema"`; APKs map[string]APKLead `json:"apks,omitempty"`; Infrastructure map[string]InfraRecord `json:"infrastructure,omitempty"`; Breaches map[string]BreachReport `json:"breaches,omitempty"`; Cases map[string]CaseRecord `json:"cases,omitempty"`; Cycles []CycleMetric `json:"cycles,omitempty"`; Alerted map[string]bool `json:"alerted,omitempty"`; LastAlert string `json:"lastAlert,omitempty"` }
type App struct { mu sync.Mutex; store Store; dir string; running bool; continuous bool; cancel context.CancelFunc; token string; client *http.Client; errs string; readOnly bool; social map[string]SocialLead; telegramOffset int64 }
type Item struct{ URL, Target, CertificateDate string }
var names=append(append([]string{"OpenPhish","PhishTank","crt.sh","URLhaus","RDAP","Google DNS","VirusTotal","Safe Browsing","urlscan archive"},featureSources...),finalSources...)
func now()string{return time.Now().UTC().Format(time.RFC3339)}
func defaults()Config{
 brands:=[]Brand{
 {"State Bank of India",[]string{"statebankofindia","sbionline","onlinesbi","sbi"},[]string{"sbi.co.in","bank.sbi","onlinesbi.sbi","onlinesbi.com"}},
 {"HDFC Bank",[]string{"hdfcbank","hdfc"},[]string{"hdfcbank.com","hdfc.bank.in"}},
 {"ICICI Bank",[]string{"icicibank","icici"},[]string{"icicibank.com","icici.bank.in"}},
 {"Axis Bank",[]string{"axisbank","axis bank"},[]string{"axisbank.com","axis.bank.in"}},
 {"Punjab National Bank",[]string{"punjabnationalbank","pnbindia","pnb"},[]string{"pnbindia.in","pnb.bank.in","pnb.co.in"}},
 {"Bank of Baroda",[]string{"bankofbaroda","barodabank"},[]string{"bankofbaroda.in","bankofbaroda.bank.in"}},
 {"Canara Bank",[]string{"canarabank","canara"},[]string{"canarabank.com","canara.bank.in"}},
 {"Union Bank",[]string{"unionbankofindia","unionbank"},[]string{"unionbankofindia.co.in","unionbankofindia.bank.in"}},
 {"Bank of India",[]string{"bankofindia","boi"},[]string{"bankofindia.co.in","bankofindia.bank.in"}},
 {"Indian Bank",[]string{"indianbank"},[]string{"indianbank.in","indianbank.bank.in"}},
 {"Kotak Mahindra Bank",[]string{"kotakmahindra","kotakbank","kotak"},[]string{"kotak.com","kotak.bank.in"}},
 {"PhonePe",[]string{"phonepe"},[]string{"phonepe.com"}},
 {"Google Pay",[]string{"googlepay","gpay"},[]string{"google.com","googlepay.com"}},
 {"Paytm",[]string{"paytm"},[]string{"paytm.com"}},
 {"BHIM",[]string{"bhimupi","bhim"},[]string{"bhimupi.org.in","npci.org.in"}},
 }
 enabled:=map[string]bool{};for _,n:=range names{enabled[n]=true}
 enabled["urlscan archive"]=false;for _,n:=range featureSources{enabled[n]=false};for _,n:=range finalSources{enabled[n]=false}
 return Config{Brands:brands,Keys:map[string]string{},Enabled:enabled,Interval:60,SocialTerms:defaultSocialTerms(),AIModel:"gpt-5-mini"}
}
func (a *App) saveLocked(){ if a.readOnly{return};a.store.Schema=10; b,e:=json.MarshalIndent(a.store,"","  ");if e==nil{p:=filepath.Join(a.dir,"state.json");e=os.WriteFile(p+".tmp",b,0600);if e==nil{e=os.Rename(p+".tmp",p)}};if e!=nil{a.errs="Local save failed: "+e.Error()}else{a.errs=""} }
func newApp(dir string)*App{
 os.MkdirAll(dir,0700); a:=&App{dir:dir,store:Store{Config:defaults(),Findings:map[string]Finding{},Health:map[string]Health{},LastFetch:map[string]time.Time{}},client:&http.Client{Timeout:25*time.Second,CheckRedirect:func(req *http.Request,via []*http.Request)error{if len(via)>3||req.URL.Scheme!="https"||!strings.EqualFold(req.URL.Hostname(),via[0].URL.Hostname())||req.URL.Port()!=via[0].URL.Port()||req.URL.User!=nil{return http.ErrUseLastResponse};return nil}}}
 if b,e:=os.ReadFile(filepath.Join(dir,"state.json"));e==nil{
  if e=json.Unmarshal(b,&a.store);e!=nil {
   a.readOnly=true
   a.store=Store{Config:defaults(),Findings:map[string]Finding{},Health:map[string]Health{},LastFetch:map[string]time.Time{}}
   a.errs="Saved state could not be read. Read-only mode protects state.json; restore a valid backup before monitoring."
  }else if a.store.Schema>10 {a.readOnly=true;a.errs="State was written by a newer version; use that version to protect your data."}else if a.store.Schema<10 {
   backup:=filepath.Join(dir,"state.pre-v10.json")
   file,err:=os.OpenFile(backup,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
   if err==nil {_,err=file.Write(b);closeErr:=file.Close();if err==nil{err=closeErr};if err!=nil{os.Remove(backup)}}else if os.IsExist(err){err=nil}
   if err!=nil{a.readOnly=true;a.errs="Could not create pre-upgrade backup; monitoring is disabled to protect existing data."}
  }
 }else if !os.IsNotExist(e){a.readOnly=true;a.errs="Could not read local state; monitoring disabled."}
 if a.store.Findings==nil{a.store.Findings=map[string]Finding{}};if a.store.Health==nil{a.store.Health=map[string]Health{}};if a.store.LastFetch==nil{a.store.LastFetch=map[string]time.Time{}};if a.store.Config.Keys==nil{a.store.Config.Keys=map[string]string{}};if a.store.Config.Enabled==nil{a.store.Config.Enabled=defaults().Enabled};if a.store.APKs==nil{a.store.APKs=map[string]APKLead{}};if a.store.Infrastructure==nil{a.store.Infrastructure=map[string]InfraRecord{}};if len(a.store.Config.SocialTerms)==0{a.store.Config.SocialTerms=defaultSocialTerms()};if a.store.Breaches==nil{a.store.Breaches=map[string]BreachReport{}};if a.store.Cases==nil{a.store.Cases=map[string]CaseRecord{}};if a.store.Alerted==nil{a.store.Alerted=map[string]bool{}};if a.store.Config.AIModel==""{a.store.Config.AIModel="gpt-5-mini"};a.social=map[string]SocialLead{}
 if !a.readOnly{h:=a.store.Health[srcBreach];if strings.Contains(h.Detail,"provider returned HTTP 308")&&strings.Contains(h.Detail,"Provider: api-pro.ransomware.live (HTTPS)."){delete(a.store.LastFetch,srcBreach)}}
 if !a.readOnly{h:=a.store.Health["OpenPhish"];if strings.Contains(h.Detail,"provider returned HTTP 302")&&!strings.Contains(h.Detail,"OpenPhish feed: raw.githubusercontent.com"){delete(a.store.LastFetch,"OpenPhish")}}
 t:=make([]byte,24);if _,e:=rand.Read(t);e!=nil{panic(e)};a.token=hex.EncodeToString(t);return a
}
func request(ctx context.Context,c *http.Client,method,endpoint string,body []byte,headers map[string]string)([]byte,int,error){
 req,e:=http.NewRequestWithContext(ctx,method,endpoint,bytes.NewReader(body));if e!=nil{return nil,0,errors.New("invalid provider request")}
 req.Header.Set("User-Agent","IndiaFraudWatch/"+version+" defensive research");for k,v:=range headers{req.Header.Set(k,v)}
 resp,e:=c.Do(req);if e!=nil{if ctx.Err()!=nil{return nil,0,ctx.Err()};return nil,0,providerConnectionError(e)}
 defer resp.Body.Close();if resp.StatusCode<200||resp.StatusCode>=300{return nil,resp.StatusCode,providerHTTPError(resp.StatusCode)}
 b,e:=io.ReadAll(io.LimitReader(resp.Body,maxBody+1));if e!=nil{return nil,resp.StatusCode,providerReadError(e)};if len(b)>maxBody{return nil,resp.StatusCode,errors.New("provider response exceeded 64 MB limit")};return b,resp.StatusCode,nil
}
func get(ctx context.Context,c *http.Client,u string)([]byte,error){b,_,e:=request(ctx,c,"GET",u,nil,nil);return b,e}
func validURL(input string)(string,string,bool){
 input=strings.TrimSpace(input);u,e:=url.Parse(input);if e!=nil||(u.Scheme!="https"&&u.Scheme!="http")||u.User!=nil||len(input)>8192{return "","",false}
 host:=strings.ToLower(strings.TrimSuffix(u.Hostname(),"."));if host==""||!strings.Contains(host,".")||strings.HasSuffix(host,".local")||strings.HasSuffix(host,".localhost")||strings.HasSuffix(host,".internal")||strings.HasSuffix(host,".onion")||net.ParseIP(host)!=nil{return "","",false}
 if port:=u.Port();port!=""{n,e:=strconv.Atoi(port);if e!=nil||n<1||n>65535{return "","",false}}
 if !validHostname(host){return "","",false}
 u.Fragment="";return u.String(),host,true
}
func compact(s string)string{var b strings.Builder;for _,r:=range strings.ToLower(s){if r>='a'&&r<='z'||r>='0'&&r<='9'{b.WriteRune(r)}};return b.String()}
func official(host string,b Brand)bool{for _,o:=range b.Official{o=strings.TrimSuffix(strings.ToLower(strings.TrimSpace(o)),".");if o!=""&&(host==o||strings.HasSuffix(host,"."+o)){return true}};return false}
func containsTerm(value,term string)bool{
 term=compact(term);if len(term)<3{return false}
 if len(term)>=5{return strings.Contains(compact(value),term)}
 for _,part:=range strings.FieldsFunc(strings.ToLower(value),func(r rune)bool{return !(r>='a'&&r<='z'||r>='0'&&r<='9')}){if part==term{return true}};return false
}
func classify(item Item,brands []Brand)(string,string,string,bool){raw,h,b,_,ok:=classifyEvidence(item,brands);return raw,h,b,ok}
func appendOnce(ss []string,s string)[]string{for _,x:=range ss{if x==s{return ss}};return append(ss,s)}
func score(f Finding)int{
 n:=25;manual,automatic:=false,false;for _,s:=range f.Sources{if s==manualPhishTankSource{manual=true};if s=="PhishTank"{automatic=true};switch s{case "OpenPhish","PhishTank":n+=40;case "URLhaus":n+=25;case "crt.sh":n+=10;case "urlscan archive":n+=8}};if manual&&!automatic{n+=20}
 for k,v:=range f.Verification{if k=="VirusTotal"&&strings.HasPrefix(v,"Flagged"){n+=20};if k=="Safe Browsing"&&strings.HasPrefix(v,"Matched"){n+=25};if k=="RDAP"&&strings.HasPrefix(v,"Recent"){n+=10}}
 for _,r:=range f.Reasons{if strings.HasPrefix(r,"Login/verification")||strings.HasPrefix(r,"Payment-related"){n+=5};if strings.HasPrefix(r,"Punycode"){n+=3}}
 if n>100{return 100};return n
}
func (a *App) ingest(items []Item,src string,c Config)int{
 a.mu.Lock();defer a.mu.Unlock();return a.ingestLocked(items,src,c)
}
func (a *App) ingestLocked(items []Item,src string,c Config)int{
 n:=0
 for _,i:=range items{raw,h,b,reason,ok:=classifyEvidence(i,c.Brands);if !ok{continue}
 f,existing:=a.store.Findings[raw];if !existing{if len(a.store.Findings)>=20000{continue};f=Finding{URL:raw,Domain:h,Brand:b,First:now(),Status:"Needs review",Verification:map[string]string{}}}
 f.Last=now();f.Sources=appendOnce(f.Sources,src);f.Reasons=appendOnce(f.Reasons,reason);for _,r:=range domainSignals(h){f.Reasons=appendOnce(f.Reasons,r)};for _,r:=range pageSignals(raw){f.Reasons=appendOnce(f.Reasons,r)};if src=="crt.sh"{f.Reasons=appendOnce(f.Reasons,"Recent certificate record; not a confirmed phishing site");if f.Verification==nil{f.Verification=map[string]string{}};if i.CertificateDate!=""{prev:=f.Verification["TLS certificate date"];if prev==""||i.CertificateDate>prev{f.Verification["TLS certificate date"]=i.CertificateDate}}}else if src==manualPhishTankSource{f.Reasons=appendOnce(f.Reasons,"Analyst-imported PhishTank CSV: claimed verified/online; authenticity and freshness not independently checked")}else if src=="urlscan archive"{f.Reasons=appendOnce(f.Reasons,"Historical public page report; not a phishing verdict")}else{f.Reasons=appendOnce(f.Reasons,"Listed by "+src)};f.Score=score(f);a.store.Findings[raw]=f;n++
 };a.saveLocked();return n
}
func fetchOpenPhish(ctx context.Context,c *http.Client)([]Item,error){
 b,e:=get(ctx,c,openPhishFeedURL);if e!=nil{return nil,fmt.Errorf("%w; OpenPhish feed: raw.githubusercontent.com",e)};return openPhish(b),nil
}
func openPhish(b []byte)[]Item{var out []Item;for _,l:=range strings.Split(string(b),"\n"){if strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)),"http"){out=append(out,Item{URL:strings.TrimSpace(l)})}};return out}
func phishTank(b []byte)([]Item,error){r:=bzip2.NewReader(bytes.NewReader(b));data,e:=io.ReadAll(io.LimitReader(r,maxBody+1));if e!=nil||len(data)>maxBody{return nil,errors.New("invalid or oversized PhishTank archive")};var x []struct{URL string `json:"url"`;Target string `json:"target"`};if e=json.Unmarshal(data,&x);e!=nil{return nil,errors.New("invalid PhishTank response")};out:=make([]Item,0,len(x));for _,v:=range x{out=append(out,Item{URL:v.URL,Target:v.Target})};return out,nil}
func urlhaus(b []byte)([]Item,error){
 if bytes.HasPrefix(b,[]byte("PK")){z,e:=zip.NewReader(bytes.NewReader(b),int64(len(b)));if e!=nil||len(z.File)==0{return nil,errors.New("invalid URLhaus ZIP")};r,e:=z.File[0].Open();if e!=nil{return nil,e};defer r.Close();b,e=io.ReadAll(io.LimitReader(r,maxBody+1));if e!=nil||len(b)>maxBody{return nil,errors.New("oversized URLhaus archive")}}
 r:=csv.NewReader(bytes.NewReader(b));r.Comment='#';r.FieldsPerRecord=-1;r.LazyQuotes=true;var out []Item;for{row,e:=r.Read();if e==io.EOF{break};if e!=nil{return nil,errors.New("invalid URLhaus CSV")};if len(row)>2&&strings.HasPrefix(strings.ToLower(row[2]),"http"){out=append(out,Item{URL:row[2]})}};return out,nil
}
func certs(b []byte)([]Item,error){
 var rows []struct{Name string `json:"name_value"`;Date string `json:"not_before"`}
 if e:=json.Unmarshal(b,&rows);e!=nil{return nil,errors.New("invalid CT response")}
 var out []Item;seen:=map[string]bool{};threshold:=time.Now().AddDate(0,0,-30).Format("2006-01-02")
 for _,r:=range rows{if len(r.Date)<10||r.Date[:10]<threshold{continue};for _,h:=range strings.Split(r.Name,"\n"){h=strings.ToLower(strings.TrimSpace(h));if strings.HasPrefix(h,"*.")||seen[h]{continue};seen[h]=true;out=append(out,Item{URL:"https://"+h+"/",CertificateDate:r.Date[:10]})}};return out,nil
}
func (a *App) health(n,state,detail string,count int){a.mu.Lock();defer a.mu.Unlock();a.store.Health[n]=Health{state,detail,now(),count};a.saveLocked()}
func pause(ctx context.Context,d time.Duration)bool{select{case <-ctx.Done():return false;case <-time.After(d):return true}}
func (a *App) eligible(n string,interval time.Duration)bool{a.mu.Lock();defer a.mu.Unlock();return time.Since(a.store.LastFetch[n])>=interval}
func (a *App) fetched(n string){a.mu.Lock();defer a.mu.Unlock();a.store.LastFetch[n]=time.Now();a.saveLocked()}
func keyNeeded(n string)bool{return n=="PhishTank"||n=="URLhaus"||n=="VirusTotal"||n=="Safe Browsing"||n=="urlscan archive"||n==srcX||n==srcTelegram||n==srcFacebook||n==srcAPK||n==srcBreach||n==srcAI||n==srcAlerts}
func (a *App) scan(ctx context.Context,c Config){
 a.scanBreaches(ctx,c);a.scanSocial(ctx,c);a.scanAPK(ctx,c);if ctx.Err()!=nil{return}
 for _,n:=range names[:4]{
  if ctx.Err()!=nil{return};if !c.Enabled[n]{a.health(n,"Disabled","Disabled in settings",0);continue};if keyNeeded(n)&&c.Keys[n]==""{a.health(n,"Key required","Enter a provider key in Settings",0);continue}
  min:=time.Hour;if n=="OpenPhish"{min=12*time.Hour};if n=="URLhaus"{min=5*time.Minute};if n=="crt.sh"{min=6*time.Hour}
  if !a.eligible(n,min){continue};a.health(n,"Running","Downloading provider data",0);a.fetched(n)
  var items []Item;var e error;var b []byte
  switch n{
  case "OpenPhish": items,e=fetchOpenPhish(ctx,a.client)
  case "PhishTank": b,e=get(ctx,a.client,"https://data.dev.phishtank.com/data/"+url.PathEscape(c.Keys[n])+"/online-valid.json.bz2");if e==nil{items,e=phishTank(b)}
  case "URLhaus": // handled after CT because provider list order
   downloadClient:=*a.client;downloadClient.Timeout=90*time.Second
   b,e=get(ctx,&downloadClient,"https://urlhaus-api.abuse.ch/v2/files/exports/"+url.PathEscape(c.Keys[n])+"/recent.csv");if e==nil{items,e=urlhaus(b)}
  case "crt.sh":
   success:=0;failed:=0
   // Search up to two distinct brand terms per brand; no typo permutations.
   terms:=map[string]bool{}
   for _,brand:=range c.Brands{
    cnt:=0
    for _,t:=range brand.Terms{if ctx.Err()!=nil{return};term:=compact(t);if len(term)<3||len(term)>40||terms[term]{continue};terms[term]=true;cnt++
     b,er:=get(ctx,a.client,"https://crt.sh/?q="+url.QueryEscape("%"+term+"%")+"&output=json&exclude=expired")
     if er==nil{var part []Item;part,er=certs(b);if er==nil{items=append(items,part...);success++}}
     if er!=nil{failed++};if !pause(ctx,2*time.Second){return};if cnt>=2{break}
    }
   }
   count:=a.ingest(items,n,c);if success==0{a.health(n,"Error","All CT queries failed or returned no valid response",count)}else if failed>0{a.health(n,"Partial",fmt.Sprintf("%d brand queries succeeded; %d failed",success,failed),count)}else{a.health(n,"Connected",fmt.Sprintf("%d brand queries completed; %d candidates",success,len(items)),count)};continue
  }
  if e!=nil{a.health(n,"Error",e.Error(),0);continue};if len(items)==0{a.health(n,"Partial","No parseable URLs received; verify provider response",0);continue}
  count:=a.ingest(items,n,c);a.health(n,"Connected",fmt.Sprintf("%d URLs parsed; %d brand matches",len(items),count),count)
 }
 a.scanInfra(ctx,c)
 a.scanArchive(ctx,c)
 a.enrich(ctx,c)
 a.recordCycle(ctx,c)
}
func (a *App) verify(ctx context.Context,n string,f Finding,c Config)(string,error){
 switch n{
 case "RDAP":
  rdapClient:=&http.Client{Timeout:25*time.Second,CheckRedirect:func(req *http.Request,via []*http.Request)error{if len(via)>3||req.URL.Scheme!="https"||req.URL.User!=nil||net.ParseIP(req.URL.Hostname())!=nil{return http.ErrUseLastResponse};return nil}}
  for _,host:=range rdapCandidates(f.Domain){
   if ctx.Err()!=nil{return "",ctx.Err()}
   b,code,e:=request(ctx,rdapClient,"GET","https://rdap.org/domain/"+url.PathEscape(host),nil,nil)
   if code==404{continue};if e!=nil{return "",e}
   var v struct{LdhName string `json:"ldhName"`; Events []struct{Action string `json:"eventAction"`;Date string `json:"eventDate"`} `json:"events"`}
   if json.Unmarshal(b,&v)!=nil||!strings.EqualFold(strings.TrimSuffix(v.LdhName,"."),host){return "",errors.New("RDAP domain response did not match lookup")}
   for _,ev:=range v.Events{if ev.Action=="registration"{
    t,e:=time.Parse(time.RFC3339,ev.Date);if e!=nil{return "Registration date unparseable for "+defang(host),nil}
    if time.Since(t)<30*24*time.Hour&&time.Since(t)>=0{return "Recent registration: "+ev.Date+" ("+defang(host)+")",nil}
    return "Registration: "+ev.Date+" ("+defang(host)+")",nil
   }}
   return "Registration date unavailable for "+defang(host),nil
  }
  return "No RDAP record found for tested host/parent names",nil
 case "Google DNS":
  b,e:=get(ctx,a.client,"https://dns.google/resolve?name="+url.QueryEscape(f.Domain)+"&type=A");if e!=nil{return "",e};var v struct{Status int;Answer []json.RawMessage};if json.Unmarshal(b,&v)!=nil{return "",errors.New("invalid DNS response")};return fmt.Sprintf("DNS status %d; %d answers (not a safety verdict)",v.Status,len(v.Answer)),nil
 case "VirusTotal":
  a.mu.Lock();day:=time.Now().UTC().Format("2006-01-02");if a.store.VTDay!=day{a.store.VTDay=day;a.store.VTCount=0};if a.store.VTCount>=450{a.mu.Unlock();return "",errors.New("daily VirusTotal request budget reached")};a.store.VTCount++;a.saveLocked();a.mu.Unlock()
  id:=base64.RawURLEncoding.EncodeToString([]byte(f.URL));b,code,e:=request(ctx,a.client,"GET","https://www.virustotal.com/api/v3/urls/"+id,nil,map[string]string{"x-apikey":c.Keys[n]});if code==404{return "No existing report (not a clean verdict)",nil};if e!=nil{return "",e};var v struct{Data struct{Attributes struct{Stats map[string]int `json:"last_analysis_stats"` } `json:"attributes"` } `json:"data"`};if json.Unmarshal(b,&v)!=nil{return "",errors.New("invalid VirusTotal response")};s:=v.Data.Attributes.Stats;if s["malicious"]+s["suspicious"]>0{return fmt.Sprintf("Flagged: %d malicious, %d suspicious",s["malicious"],s["suspicious"]),nil};return "No flags in existing report (not a clean verdict)",nil
 case "Safe Browsing":
  data,_:=json.Marshal(map[string]any{"client":map[string]string{"clientId":"india-fraud-watch","clientVersion":version},"threatInfo":map[string]any{"threatTypes":[]string{"MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"},"platformTypes":[]string{"ANY_PLATFORM"},"threatEntryTypes":[]string{"URL"},"threatEntries":[]map[string]string{{"url":f.URL}}}})
  b,_,e:=request(ctx,a.client,"POST","https://safebrowsing.googleapis.com/v4/threatMatches:find?key="+url.QueryEscape(c.Keys[n]),data,map[string]string{"Content-Type":"application/json"});if e!=nil{return "",e};var v struct{Matches []json.RawMessage};if json.Unmarshal(b,&v)!=nil{return "",errors.New("invalid Safe Browsing response")};if len(v.Matches)>0{return fmt.Sprintf("Matched %d threat list entries",len(v.Matches)),nil};return "No list match (not a clean verdict)",nil
 };return "",errors.New("unknown provider")
}
func (a *App) enrich(ctx context.Context,c Config){
 for _,n:=range names[4:8]{
  if ctx.Err()!=nil{return};if !c.Enabled[n]{a.health(n,"Disabled","Disabled in settings",0);continue};if keyNeeded(n)&&c.Keys[n]==""{a.health(n,"Key required","Enter a provider key in Settings",0);continue};if !c.Enrich{a.health(n,"Opt-in required","Enable external verification in Settings",0);continue}
  a.mu.Lock();var fs []Finding;for _,f:=range a.store.Findings{if f.Verification[n]==""{fs=append(fs,f)}};a.mu.Unlock();sort.Slice(fs,func(i,j int)bool{return fs[i].Score>fs[j].Score});if len(fs)>10{fs=fs[:10]};if len(fs)==0{a.health(n,"Idle","No new candidates awaiting verification",0);continue}
  a.health(n,"Running","Checking highest-risk pending candidates",0);count:=0;var lastErr error
  for j,f:=range fs{if ctx.Err()!=nil{return};if j>0{d:=2*time.Second;if n=="VirusTotal"{d=16*time.Second};if !pause(ctx,d){return}}
   result,e:=a.verify(ctx,n,f,c);if e!=nil{lastErr=e;break};a.mu.Lock();curr:=a.store.Findings[f.URL];if curr.Verification==nil{curr.Verification=map[string]string{}};curr.Verification[n]=result;curr.Score=score(curr);a.store.Findings[f.URL]=curr;a.saveLocked();a.mu.Unlock();count++
  };if lastErr!=nil{a.health(n,"Error",lastErr.Error(),count)}else{a.health(n,"Connected","Verification complete",count)}
 }
}
func (a *App) start(continuous bool)bool{
 a.mu.Lock();if a.running||a.readOnly{a.mu.Unlock();return false};ctx,cancel:=context.WithCancel(context.Background());a.cancel=cancel;a.running=true;a.continuous=continuous;a.mu.Unlock()
 go func(){defer func(){a.mu.Lock();a.running=false;a.continuous=false;a.store.LastRun=now();for n,h:=range a.store.Health{if h.State=="Running"{h.State="Stopped";h.Detail="Scan interrupted";a.store.Health[n]=h}};a.saveLocked();a.mu.Unlock()}();for{a.mu.Lock();c:=a.store.Config;a.mu.Unlock();a.scan(ctx,c);a.mu.Lock();a.store.LastRun=now();a.saveLocked();a.mu.Unlock();if !continuous||!pause(ctx,time.Duration(c.Interval)*time.Minute){return}}}();return true
}
func (a *App) stop(){a.mu.Lock();defer a.mu.Unlock();if a.cancel!=nil{a.cancel()}}
func defang(s string)string{s=strings.Replace(s,"https://","hxxps://",1);s=strings.Replace(s,"http://","hxxp://",1);return strings.ReplaceAll(s,".","[.]")}
func sanitizeCSV(s string)string{if len(s)>0&&strings.ContainsAny(s[:1],"=+-@\t\r"){return "'"+s};return s}
func writeJSON(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json");w.WriteHeader(status);json.NewEncoder(w).Encode(v)}
func (a *App) handler()http.Handler{
 mux:=http.NewServeMux()
 mux.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){if r.URL.Path!="/"{http.NotFound(w,r);return};w.Header().Set("Content-Type","text/html; charset=utf-8");io.WriteString(w,strings.ReplaceAll(dashboard,"__SESSION_TOKEN__",a.token))})
 mux.HandleFunc("/api/state",func(w http.ResponseWriter,r *http.Request){a.mu.Lock();defer a.mu.Unlock();var fs []Finding;for _,f:=range a.store.Findings{f.URL=defang(f.URL);f.Domain=defang(f.Domain);fs=append(fs,f)};sort.Slice(fs,func(i,j int)bool{if fs[i].Score==fs[j].Score{return fs[i].Last>fs[j].Last};return fs[i].Score>fs[j].Score});if fs==nil{fs=[]Finding{}};c:=a.store.Config;c.Keys=map[string]string{};for k,v:=range a.store.Config.Keys{if v!=""{c.Keys[k]="configured"}};infrastructure,clusters:=a.infraSummaryLocked();writeJSON(w,200,map[string]any{"reports":a.breachSummaryLocked(),"assessments":a.assessmentsLocked(),"cases":a.caseSummaryLocked(),"cycles":a.store.Cycles,"social":a.socialSummaryLocked(),"apks":a.apkSummaryLocked(),"infrastructure":infrastructure,"clusters":clusters,"findings":fs,"health":a.store.Health,"config":c,"running":a.running,"continuous":a.continuous,"lastRun":a.store.LastRun,"error":a.errs,"sources":names,"readOnly":a.readOnly,"references":a.referenceSummariesLocked()})})
 mux.HandleFunc("/api/start",func(w http.ResponseWriter,r *http.Request){var x struct{Continuous bool};json.NewDecoder(r.Body).Decode(&x);writeJSON(w,200,map[string]bool{"started":a.start(x.Continuous)})})
 mux.HandleFunc("/api/stop",func(w http.ResponseWriter,r *http.Request){a.stop();writeJSON(w,200,map[string]bool{"stopping":true})})
 mux.HandleFunc("/api/config",func(w http.ResponseWriter,r *http.Request){var c Config;if json.NewDecoder(r.Body).Decode(&c)!=nil||c.Interval<15||c.Interval>1440||len(c.Brands)==0||len(c.Brands)>30{writeJSON(w,400,map[string]string{"error":"Enter 1–30 brands and interval 15–1440 minutes."});return};for _,b:=range c.Brands{if strings.TrimSpace(b.Name)==""||len(b.Terms)==0||len(b.Terms)>10||len(b.Official)>20{writeJSON(w,400,map[string]string{"error":"Each brand needs a name and 1–10 terms, up to 20 official domains."});return}};if e:=validateIntelligenceConfig(&c);e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return};if e:=validateFinalConfig(&c);e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return};a.mu.Lock();defer a.mu.Unlock();if a.readOnly{writeJSON(w,409,map[string]string{"error":"Read-only: restore a valid local state first."});return};if a.running{writeJSON(w,409,map[string]string{"error":"Stop monitoring before changing settings."});return};if c.Keys==nil{c.Keys=map[string]string{}};for _,k:=range names{if c.Keys[k]=="configured"{c.Keys[k]=a.store.Config.Keys[k]}};if c.Enabled[srcAlerts]&&c.Keys[srcAlerts]!=""&&c.Keys[srcAlerts]==c.Keys[srcTelegram]{writeJSON(w,400,map[string]string{"error":"Use separate bot tokens for public channel monitoring and alerts."});return};if c.AlertChat!=a.store.Config.AlertChat||c.Keys[srcAlerts]!=a.store.Config.Keys[srcAlerts]{a.store.Alerted=map[string]bool{};a.store.LastAlert=""};if c.Keys[srcBreach]!=a.store.Config.Keys[srcBreach]&&!strings.Contains(a.store.Health[srcBreach].Detail,"HTTP 429"){delete(a.store.LastFetch,srcBreach)};if c.Keys[srcTelegram]!=a.store.Config.Keys[srcTelegram]{a.telegramOffset=0};a.social=map[string]SocialLead{};a.store.Config=c;a.saveLocked();writeJSON(w,200,map[string]bool{"saved":true})})
 mux.HandleFunc("/api/review",func(w http.ResponseWriter,r *http.Request){var x struct{URL,Status string};json.NewDecoder(r.Body).Decode(&x);if x.Status!="Needs review"&&x.Status!="Reviewed: suspicious"&&x.Status!="Reviewed: benign"{writeJSON(w,400,map[string]string{"error":"Invalid status"});return};a.mu.Lock();defer a.mu.Unlock();if a.readOnly{writeJSON(w,409,map[string]string{"error":"State is read-only."});return};for k,f:=range a.store.Findings{if defang(k)==x.URL{f.Status=x.Status;a.store.Findings[k]=f;a.saveLocked();writeJSON(w,200,map[string]bool{"saved":true});return}};writeJSON(w,404,map[string]string{"error":"Not found"})})
 mux.HandleFunc("/api/export",func(w http.ResponseWriter,r *http.Request){a.mu.Lock();defer a.mu.Unlock();w.Header().Set("Content-Type","text/csv; charset=utf-8");w.Header().Set("Content-Disposition","attachment; filename=india-fraud-watch.csv");cw:=csv.NewWriter(w);cw.Write([]string{"Defanged URL","Domain","Brand","Sources","Score","First seen UTC","Last seen UTC","Status","Signals","Evidence"});for _,f:=range a.store.Findings{ev,_:=json.Marshal(f.Verification);row:=[]string{defang(f.URL),defang(f.Domain),f.Brand,strings.Join(f.Sources,"; "),strconv.Itoa(f.Score),f.First,f.Last,f.Status,strings.Join(f.Reasons,"; "),string(ev)};for i:=range row{row[i]=sanitizeCSV(row[i])};cw.Write(row)};cw.Flush()})
 a.registerVisualRoutes(mux);a.registerAPKRoute(mux);a.registerFinalRoutes(mux);a.registerPhishTankImport(mux)
 mux.HandleFunc("/api/shutdown",func(w http.ResponseWriter,r *http.Request){a.stop();writeJSON(w,200,map[string]bool{"shutdown":true});go func(){time.Sleep(500*time.Millisecond);os.Exit(0)}()})
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("Cache-Control","no-store");w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("X-Frame-Options","DENY");w.Header().Set("Referrer-Policy","no-referrer");w.Header().Set("Content-Security-Policy","default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline' 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");host,_,e:=net.SplitHostPort(r.Host);if e!=nil||host!="127.0.0.1"{http.Error(w,"Local access only",403);return};if strings.HasPrefix(r.URL.Path,"/api/"){if r.Header.Get("X-Local-Token")!=a.token{http.Error(w,"Session token required",403);return};if r.URL.Path!="/api/state"&&r.URL.Path!="/api/export"&&r.Method!="POST"{http.Error(w,"POST required",405);return};limit:=int64(1<<20);if r.URL.Path=="/api/visual/reference"||r.URL.Path=="/api/visual/compare"{limit=12<<20};if r.URL.Path=="/api/phishtank/import"{limit=maxPhishTankCSV};r.Body=http.MaxBytesReader(w,r.Body,limit)};mux.ServeHTTP(w,r)})
}
func main(){
 dir,e:=os.UserConfigDir();if e!=nil{fmt.Println(e);return};dir=filepath.Join(dir,"IndiaFraudWatch");if os.Getenv("IFW_DATA_DIR")!=""{dir=os.Getenv("IFW_DATA_DIR")};a:=newApp(dir)
 l,e:=net.Listen("tcp","127.0.0.1:8766");if e!=nil{l,e=net.Listen("tcp","127.0.0.1:0")};if e!=nil{fmt.Println(e);return}
 endpoint:="http://"+l.Addr().String()+"/";fmt.Println("India Fraud Watch "+version+" • "+endpoint);fmt.Println("Local data:",dir)
 if os.Getenv("IFW_NO_BROWSER")!="1"{go func(){time.Sleep(300*time.Millisecond);switch runtime.GOOS{case "windows":exec.Command("rundll32","url.dll,FileProtocolHandler",endpoint).Start();case "darwin":exec.Command("open",endpoint).Start();default:exec.Command("xdg-open",endpoint).Start()}}()}
 s:=&http.Server{Handler:a.handler(),ReadHeaderTimeout:5*time.Second,WriteTimeout:30*time.Second,IdleTimeout:60*time.Second};if err:=s.Serve(l);err!=nil{fmt.Println(err)}
}
