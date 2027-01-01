package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "net/http"
 "net/netip"
 "net/url"
 "regexp"
 "sort"
 "strconv"
 "strings"
 "time"
 "unicode"
 "unicode/utf8"
)

const (
 srcX="X public search"
 srcTelegram="Telegram public channels"
 srcFacebook="Facebook public Pages"
 srcAPK="MalwareBazaar APK"
 srcInfra="Infrastructure DNS"
 srcRIPE="RIPEstat routing"
)
var featureSources=[]string{srcX,srcTelegram,srcFacebook,srcAPK,srcInfra,srcRIPE}

type SocialTerm struct { Language string `json:"language"`; Term string `json:"term"` }
type SocialLead struct {
 Platform string `json:"platform"`
 Link string `json:"link"`
 Observed string `json:"observed"`
 Published string `json:"published"`
 Matches []string `json:"matches"`
 KnownDomains []string `json:"knownDomains"`
 IndiaSignals []string `json:"indiaSignals"`
}
type APKLead struct {
 SHA256 string `json:"sha256"`
 Name string `json:"name"`
 FirstSeen string `json:"firstSeen"`
 Family string `json:"family"`
 Tags []string `json:"tags"`
 IndiaSignals []string `json:"indiaSignals"`
 Sources []string `json:"sources"`
 Result string `json:"result"`
 Updated string `json:"updated"`
}
type RouteInfo struct {
 IP string `json:"ip"`
 Prefix string `json:"prefix"`
 ASN []string `json:"asn"`
 Holders []string `json:"holders"`
}
type InfraRecord struct {
 Domain string `json:"domain"`
 IPs []string `json:"ips"`
 CNAME []string `json:"cname"`
 NS []string `json:"ns"`
 Routes []RouteInfo `json:"routes"`
 Updated string `json:"updated"`
 Status string `json:"status"`
}
type InfraCluster struct {
 Type string `json:"type"`
 Indicator string `json:"indicator"`
 Domains []string `json:"domains"`
}
var (
 digitsOnly=regexp.MustCompile(`^[0-9]{1,24}$`)
 tgUsername=regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{3,31}$`)
 tgToken=regexp.MustCompile(`^[0-9]{4,15}:[A-Za-z0-9_-]{20,100}$`)
 sha256Pattern=regexp.MustCompile(`^[a-f0-9]{64}$`)
 urlPattern=regexp.MustCompile(`https?://[^\s<>"']+`)
)
func defaultSocialTerms()[]SocialTerm{return []SocialTerm{
 {"English","UPI scam"},{"English","KYC fraud"},{"English","fake loan app"},{"English","banking phishing"},{"English","digital arrest scam"},{"English","fake bank app"},
 {"Hindi","यूपीआई ठगी"},{"Hindi","केवाईसी धोखाधड़ी"},{"Hindi","फर्जी लोन ऐप"},{"Hindi","डिजिटल अरेस्ट"},
 {"Bengali","ইউপিআই প্রতারণা"},{"Bengali","ভুয়া ঋণ অ্যাপ"},{"Bengali","ব্যাংক জালিয়াতি"},
 {"Assamese","ইউপিআই প্ৰৱঞ্চনা"},{"Assamese","ভুৱা ঋণ এপ"},{"Assamese","বেংক জালিয়াতি"},
}}
func socialLang(s string)bool{return s=="English"||s=="Hindi"||s=="Bengali"||s=="Assamese"}
func normalizePhrase(s string)string{
 var b strings.Builder
 for _,r:=range strings.ToLower(s){if unicode.IsLetter(r)||unicode.IsMark(r)||unicode.IsDigit(r){b.WriteRune(r)}else{b.WriteByte(' ')}}
 return strings.Join(strings.Fields(b.String())," ")
}
func matchTerms(text string,terms []SocialTerm)[]string{
 text=" "+normalizePhrase(text)+" "
 out:=[]string{}
 for _,t:=range terms{p:=normalizePhrase(t.Term);if p!=""&&strings.Contains(text," "+p+" "){out=appendOnce(out,t.Language+": "+t.Term)}}
 return out
}
func validateIntelligenceConfig(c *Config)error{
 if len(c.SocialTerms)==0{c.SocialTerms=defaultSocialTerms()}
 if len(c.SocialTerms)>40||len(c.TelegramChannels)>20||len(c.FacebookPages)>20{return errors.New("Maximum 40 fraud phrases and 20 channels/Pages per platform.")}
 for _,t:=range c.SocialTerms{
  if !socialLang(t.Language)||utf8.RuneCountInString(normalizePhrase(t.Term))<3||utf8.RuneCountInString(t.Term)>80||strings.ContainsAny(t.Term,"\r\n"){return errors.New("Use 3–80 character fraud phrases in English, Hindi, Bengali or Assamese.")}
 }
 for i,s:=range c.TelegramChannels{s=strings.TrimPrefix(strings.TrimSpace(s),"@");if !tgUsername.MatchString(s){return errors.New("Telegram sources must be public channel usernames (no private links).")};c.TelegramChannels[i]=strings.ToLower(s)}
 for i,s:=range c.FacebookPages{s=strings.TrimSpace(s);if !digitsOnly.MatchString(s){return errors.New("Facebook sources must be authorized numeric public Page IDs.")};c.FacebookPages[i]=s}
 return nil
}
func publicSocialLink(platform,raw string)string{
 u,e:=url.Parse(raw);if e!=nil||u.Scheme!="https"||u.User!=nil||u.Port()!=""{return ""}
 h:=strings.ToLower(u.Hostname())
 switch platform{
 case srcX:if h!="x.com"||!strings.HasPrefix(u.Path,"/i/web/status/")||!digitsOnly.MatchString(strings.TrimPrefix(u.Path,"/i/web/status/")){return ""}
 case srcTelegram:
  bits:=strings.Split(strings.Trim(u.Path,"/"),"/");if h!="t.me"||len(bits)!=2||!tgUsername.MatchString(bits[0])||!digitsOnly.MatchString(bits[1]){return ""}
 case srcFacebook:
  if h!="facebook.com"&&h!="www.facebook.com"&&h!="m.facebook.com"{return ""}
  // Retain only a published post permalink, not arbitrary external redirects.
  if !strings.Contains(u.Path,"/posts/")&&!strings.Contains(u.Path,"/videos/")&&u.Path!="/permalink.php"&&u.Path!="/story.php"{return ""}
  if u.Path=="/permalink.php"||u.Path=="/story.php"{q:=u.Query();if !digitsOnly.MatchString(q.Get("story_fbid"))||!digitsOnly.MatchString(q.Get("id")){return ""};u.RawQuery=url.Values{"story_fbid":{q.Get("story_fbid")},"id":{q.Get("id")}}.Encode()}else{u.RawQuery=""}
 default:return ""
 }
 if platform!=srcFacebook{u.RawQuery=""};u.Fragment="";return u.String()
}
func (a *App) collectSocial(platform,link,text,published string,c Config)bool{
 link=publicSocialLink(platform,link);if link==""||len(text)>32000{return false}
 matches:=matchTerms(text,c.SocialTerms);if len(matches)==0{return false}
 a.mu.Lock();defer a.mu.Unlock()
 if a.social==nil{a.social=map[string]SocialLead{}}
 found:=map[string]bool{}
 for _,raw:=range urlPattern.FindAllString(text,20){_,h,ok:=validURL(strings.TrimRight(raw,".,);]"));if ok{found[h]=true}}
 domains:=[]string{}
 for _,f:=range a.store.Findings{if found[f.Domain]{domains=appendOnce(domains,defang(f.Domain));if len(domains)>=10{break}}}
 key:=platform+" "+link
 if len(a.social)>=500&&a.social[key].Link==""{
  oldKey,oldTime:="","";for k,v:=range a.social{if oldKey==""||v.Observed<oldTime{oldKey,oldTime=k,v.Observed}};delete(a.social,oldKey)
 }
 a.social[key]=SocialLead{platform,link,now(),published,matches,domains,socialIndiaSignals(text,c)}
 return true
}
func (a *App) socialSummaryLocked()[]SocialLead{
 out:=[]SocialLead{};threshold:=time.Now().Add(-24*time.Hour).Format(time.RFC3339)
 for k,v:=range a.social{if v.Observed<threshold{delete(a.social,k);continue};out=append(out,v)}
 sort.Slice(out,func(i,j int)bool{return out[i].Observed>out[j].Observed});return out
}
func (a *App) beginSocial(n string,c Config,min time.Duration)bool{
 if !c.Enabled[n]{a.health(n,"Disabled","Enable an authorized public-content connector in settings",0);return false}
 if !c.SocialOptIn{a.health(n,"Opt-in required","Confirm authorized public-content API use",0);return false}
 if c.Keys[n]==""{a.health(n,"Key required","Configure authorized provider credentials",0);return false}
 if !a.eligible(n,min){return false}
 return true
}
func (a *App) scanSocial(ctx context.Context,c Config){
 a.scanX(ctx,c);if ctx.Err()!=nil{return};a.scanTelegram(ctx,c);if ctx.Err()!=nil{return};a.scanFacebook(ctx,c)
}
func (a *App) scanX(ctx context.Context,c Config){
 if ctx.Err()!=nil||!a.beginSocial(srcX,c,30*time.Minute){return}
 a.health(srcX,"Running","Searching recent public fraud-related posts",0);a.fetched(srcX)
 good,bad,matches,skipped:=0,0,0,0
 // Application-only credentials are required; also fail closed unless the
 // expanded author metadata explicitly says the account is not protected.
 for _,lang:=range []string{"English","Hindi","Bengali","Assamese"}{
  if ctx.Err()!=nil{return}
  phrases:=[]string{};for _,t:=range c.SocialTerms{if t.Language==lang{phrases=append(phrases,`"`+normalizePhrase(t.Term)+`"`)}}
  if len(phrases)==0{continue}
  for start:=0;start<len(phrases);start+=4{
   if ctx.Err()!=nil{return};end:=min(start+4,len(phrases))
   q:="("+strings.Join(phrases[start:end]," OR ")+") -is:retweet"
   params:=url.Values{"query":{q},"max_results":{"50"},"post.fields":{"created_at,entities"},"expansions":{"author_id"},"user.fields":{"protected"}}
   data,code,e:=request(ctx,a.client,"GET","https://api.x.com/2/tweets/search/recent?"+params.Encode(),nil,map[string]string{"Authorization":"Bearer "+c.Keys[srcX]})
   if e!=nil{bad++;if code==401||code==403||code==429{a.health(srcX,"Error",fmt.Sprintf("Provider HTTP %d; check plan, permissions or quota",code),matches);return};continue}
   var reply struct{
    Data []struct{ID string;Text string; AuthorID string `json:"author_id"`; Created string `json:"created_at"`; Entities struct{URLs []struct{Expanded string `json:"expanded_url"`} `json:"urls"`}}
    Includes struct{Users []struct{ID string;Protected *bool}}
    Errors []json.RawMessage
    Meta struct{ResultCount *int `json:"result_count"`}
   }
   if json.Unmarshal(data,&reply)!=nil||(reply.Data==nil&&reply.Meta.ResultCount==nil)||len(reply.Errors)>0{bad++;continue};good++
   public:=map[string]bool{};for _,u:=range reply.Includes.Users{public[u.ID]=u.Protected!=nil&&!*u.Protected}
   for _,p:=range reply.Data{if !public[p.AuthorID]||!digitsOnly.MatchString(p.ID){skipped++;continue}
    text:=p.Text;for _,u:=range p.Entities.URLs{if len(u.Expanded)<=8192{text+=" "+u.Expanded}}
    if a.collectSocial(srcX,"https://x.com/i/web/status/"+p.ID,text,p.Created,c){matches++}
   }
   if !pause(ctx,time.Second){return}
  }
 }
 state:="Connected";if good==0&&bad>0{state="Error"}else if bad>0||skipped>0{state="Partial"}
 a.health(srcX,state,fmt.Sprintf("%d query batches; %d failures; %d matching posts; %d skipped without confirmed public metadata",good,bad,matches,skipped),matches)
}
func (a *App) scanTelegram(ctx context.Context,c Config){
 if ctx.Err()!=nil||!a.beginSocial(srcTelegram,c,2*time.Minute){return}
 if !tgToken.MatchString(c.Keys[srcTelegram])||len(c.TelegramChannels)==0{a.health(srcTelegram,"Configuration required","Enter a dedicated bot token and allowed public channel usernames",0);return}
 allow:=map[string]bool{};for _,v:=range c.TelegramChannels{allow[strings.ToLower(v)]=true}
 a.mu.Lock();offset:=a.telegramOffset;a.mu.Unlock()
 p:=url.Values{"offset":{strconv.FormatInt(offset,10)},"limit":{"100"},"timeout":{"0"},"allowed_updates":{`["channel_post","edited_channel_post"]`}}
 a.health(srcTelegram,"Running","Polling dedicated bot for public channel posts",0);a.fetched(srcTelegram)
 data,code,e:=request(ctx,a.client,"GET","https://api.telegram.org/bot"+c.Keys[srcTelegram]+"/getUpdates?"+p.Encode(),nil,nil)
 if e!=nil{a.health(srcTelegram,"Error",fmt.Sprintf("Telegram HTTP %d or connection failure; check token, membership, and webhook conflicts",code),0);return}
 type message struct{ID int64 `json:"message_id"`;Date int64;Text string;Caption string;Chat struct{Type string;Username string}}
 var reply struct{OK bool;Result []struct{ID int64 `json:"update_id"`;Post *message `json:"channel_post"`;Edited *message `json:"edited_channel_post"`}}
 if json.Unmarshal(data,&reply)!=nil||!reply.OK||reply.Result==nil{a.health(srcTelegram,"Error","Invalid bot response",0);return}
 matches:=0;skipped:=0
 for _,u:=range reply.Result{
  offset=max(offset,u.ID+1);m:=u.Post;if m==nil{m=u.Edited}
  if m==nil||m.Chat.Type!="channel"||!allow[strings.ToLower(m.Chat.Username)]||!tgUsername.MatchString(m.Chat.Username)||m.ID<=0{skipped++;continue}
  if a.collectSocial(srcTelegram,"https://t.me/"+m.Chat.Username+"/"+strconv.FormatInt(m.ID,10),m.Text+" "+m.Caption,time.Unix(m.Date,0).UTC().Format(time.RFC3339),c){matches++}
 }
 a.mu.Lock();a.telegramOffset=offset;a.mu.Unlock()
 a.health(srcTelegram,"Connected",fmt.Sprintf("%d updates; %d public keyword matches; %d outside public channel scope",len(reply.Result),matches,skipped),matches)
}
func (a *App) scanFacebook(ctx context.Context,c Config){
 if ctx.Err()!=nil||!a.beginSocial(srcFacebook,c,time.Hour){return}
 if len(c.FacebookPages)==0{a.health(srcFacebook,"Configuration required","Enter authorized public numeric Page IDs",0);return}
 a.health(srcFacebook,"Running","Reading published Page posts",0);a.fetched(srcFacebook)
 good,bad,matches,skipped:=0,0,0,0
 for _,id:=range c.FacebookPages{
  if ctx.Err()!=nil{return};if !digitsOnly.MatchString(id){bad++;continue}
  q:=url.Values{"fields":{"id,message,created_time,permalink_url,privacy"},"limit":{"30"}}
  data,code,e:=request(ctx,a.client,"GET","https://graph.facebook.com/v25.0/"+id+"/published_posts?"+q.Encode(),nil,map[string]string{"Authorization":"Bearer "+c.Keys[srcFacebook]})
  if e!=nil{bad++;if code==401||code==403||code==429{break};continue}
  var resp struct{Data []struct{Message string;Created string `json:"created_time"`;Link string `json:"permalink_url"`;Privacy struct{Value string}};Error json.RawMessage}
  if json.Unmarshal(data,&resp)!=nil||resp.Data==nil||len(resp.Error)>0{bad++;continue};good++
  for _,p:=range resp.Data{
   // No private/restricted posts; lack of an explicit public marker is not permission.
   if p.Privacy.Value!="EVERYONE"{skipped++;continue}
   if a.collectSocial(srcFacebook,p.Link,p.Message,p.Created,c){matches++}
  }
  if !pause(ctx,time.Second){return}
 }
 state:="Connected";if good==0&&bad>0{state="Error"}else if bad>0||skipped>0{state="Partial"}
 a.health(srcFacebook,state,fmt.Sprintf("%d Pages read; %d failed; %d matching published posts; %d skipped without explicit public marker",good,bad,matches,skipped),matches)
}

func cleanMetadata(s string,n int)string{
 s=strings.Map(func(r rune)rune{if unicode.IsControl(r){return ' '};return r},s)
 rr:=[]rune(s);if len(rr)>n{rr=rr[:n]};return defang(string(rr))
}
func socialIndiaSignals(text string,c Config)[]string{
 out:=indiaAPKSignals(text,c)
 normalized:=" "+normalizePhrase(text)+" "
 for _,v:=range []string{"भारत","भारतीय","यूपीआई","आधार","ভারত","ইউপিআই","আধার","ভাৰত","ভাৰতীয়","ইউ পি আই","भारतीय बैंक"}{
  if strings.Contains(normalized," "+normalizePhrase(v)+" "){out=appendOnce(out,"India/payment context: "+v)}
 }
 if strings.Contains(text,"₹"){out=appendOnce(out,"Indian rupee symbol")}
 return out
}
func indiaAPKSignals(text string,c Config)[]string{
 out:=[]string{}
 for _,b:=range c.Brands{for _,term:=range b.Terms{if containsTerm(text,term){out=appendOnce(out,"Brand term: "+b.Name);break}}}
 for _,t:=range []string{"india","aadhaar","aadhar","upi","bhim","pan card","rbi","digilocker","pm kisan"}{if containsTerm(text,t){out=appendOnce(out,"India/payment term: "+t)}}
 return out
}
func parseAPKFeed(data []byte,c Config)([]APKLead,error){
 var resp struct{Status string `json:"query_status"`;Data []struct{SHA string `json:"sha256_hash"`;Name string `json:"file_name"`;Type string `json:"file_type"`;Seen string `json:"first_seen"`;Family string `json:"signature"`;Tags []string}}
 if json.Unmarshal(data,&resp)!=nil{return nil,errors.New("Invalid MalwareBazaar metadata")}
 if resp.Status=="no_results"{return []APKLead{},nil};if resp.Status!="ok"{return nil,errors.New("MalwareBazaar query failed; check key, quota or supported APK file type")}
 out:=[]APKLead{};for _,r:=range resp.Data{
  hash:=strings.ToLower(r.SHA);if !sha256Pattern.MatchString(hash)||!strings.EqualFold(r.Type,"apk"){continue}
  tags:=[]string{};for i,t:=range r.Tags{if i>=20{break};tags=append(tags,cleanMetadata(t,80))}
  out=append(out,APKLead{hash,cleanMetadata(r.Name,120),cleanMetadata(r.Seen,40),cleanMetadata(r.Family,100),tags,indiaAPKSignals(r.Name+" "+strings.Join(r.Tags," "),c),[]string{srcAPK},"Provider-listed malware metadata; India relevance is heuristic",now()})
  if len(out)>=200{break}
 }
 return out,nil
}
func (a *App) saveAPK(rec APKLead)bool{a.mu.Lock();defer a.mu.Unlock();ok:=a.mergeAPKLocked(rec);if ok{a.saveLocked()};return ok}
func (a *App) mergeAPKLocked(rec APKLead)bool{
 if a.store.APKs==nil{a.store.APKs=map[string]APKLead{}}
 old,exists:=a.store.APKs[rec.SHA256]
 if !exists&&len(a.store.APKs)>=5000{return false}
 if exists{
  if rec.Name==""{rec.Name=old.Name};if rec.FirstSeen==""{rec.FirstSeen=old.FirstSeen};if rec.Family==""{rec.Family=old.Family}
  if len(rec.Tags)==0{rec.Tags=old.Tags};if len(rec.IndiaSignals)==0{rec.IndiaSignals=old.IndiaSignals}
  for _,s:=range old.Sources{rec.Sources=appendOnce(rec.Sources,s)}
  if strings.Contains(old.Result,rec.Result){rec.Result=old.Result}else if old.Result!=""&&!strings.Contains(rec.Result,old.Result)&&len(old.Result)<600{rec.Result=old.Result+" | "+rec.Result}
 }
 a.store.APKs[rec.SHA256]=rec;return true
}
func (a *App) scanAPK(ctx context.Context,c Config){
 if ctx.Err()!=nil{return};if !c.Enabled[srcAPK]{a.health(srcAPK,"Disabled","Enable APK metadata discovery in settings",0);return}
 if c.Keys[srcAPK]==""{a.health(srcAPK,"Key required","Enter MalwareBazaar Auth-Key",0);return}
 if !a.eligible(srcAPK,6*time.Hour){return}
 a.health(srcAPK,"Running","Querying existing APK malware metadata only",0);a.fetched(srcAPK)
 data,_,e:=request(ctx,a.client,"POST","https://mb-api.abuse.ch/api/v1/",[]byte("query=get_file_type&file_type=apk&limit=100"),map[string]string{"Auth-Key":c.Keys[srcAPK],"Content-Type":"application/x-www-form-urlencoded"})
 if e!=nil{a.health(srcAPK,"Error",e.Error(),0);return}
 records,e:=parseAPKFeed(data,c);if e!=nil{a.health(srcAPK,"Error",e.Error(),0);return}
 kept,india:=0,0;a.mu.Lock();for _,r:=range records{if a.mergeAPKLocked(r){kept++;if len(r.IndiaSignals)>0{india++}}};a.saveLocked();a.mu.Unlock()
 a.health(srcAPK,"Connected",fmt.Sprintf("%d APK records; %d India/brand term matches; no samples downloaded",kept,india),kept)
}
func (a *App) verifyAPKHash(ctx context.Context,hash string,c Config)(string,error){
 a.mu.Lock();day:=time.Now().UTC().Format("2006-01-02");if a.store.VTDay!=day{a.store.VTDay=day;a.store.VTCount=0};if a.store.VTCount>=450{a.mu.Unlock();return "",errors.New("Daily VirusTotal request budget reached")};a.store.VTCount++;a.saveLocked();a.mu.Unlock()
 data,code,e:=request(ctx,a.client,"GET","https://www.virustotal.com/api/v3/files/"+hash,nil,map[string]string{"x-apikey":c.Keys["VirusTotal"]})
 if code==404{return "No existing VirusTotal report (not a clean verdict)",nil};if e!=nil{return "",e}
 var v struct{Data struct{Attributes struct{Stats map[string]int `json:"last_analysis_stats"`}}}
 if json.Unmarshal(data,&v)!=nil||v.Data.Attributes.Stats==nil{return "",errors.New("Invalid existing file report")}
 stats:=v.Data.Attributes.Stats;return fmt.Sprintf("VirusTotal existing report: %d malicious, %d suspicious engine flags; not a definitive verdict",stats["malicious"],stats["suspicious"]),nil
}
func (a *App) registerAPKRoute(mux *http.ServeMux){
 mux.HandleFunc("/api/apk/hash",func(w http.ResponseWriter,r *http.Request){
  var x struct{SHA256 string;Verify bool}
  if json.NewDecoder(r.Body).Decode(&x)!=nil{writeJSON(w,400,map[string]string{"error":"Invalid hash request"});return}
  h:=strings.ToLower(strings.TrimSpace(x.SHA256))
  if !sha256Pattern.MatchString(h){writeJSON(w,400,map[string]string{"error":"Enter a valid 64-character SHA-256."});return}
  a.mu.Lock();c:=a.store.Config;ro:=a.readOnly;existing,ok:=a.store.APKs[h];busy:=a.running;a.mu.Unlock()
  if ro||busy{writeJSON(w,409,map[string]string{"error":"Stop monitoring and ensure local state is writable."});return}
  if x.Verify&&(!c.Enrich||c.Keys["VirusTotal"]==""||!c.Enabled["VirusTotal"]){writeJSON(w,400,map[string]string{"error":"External hash lookup requires enabled VirusTotal, a configured key and external verification opt-in."});return}
  rec:=APKLead{SHA256:h,Name:"Analyst-supplied SHA-256",Sources:[]string{"Local analyst hash"},Result:"No cached APK listing; unknown does not mean safe",Updated:now()}
  if ok{rec=existing;rec.Sources=appendOnce(rec.Sources,"Local analyst hash");rec.Updated=now()}
  if x.Verify{ctx,cancel:=context.WithTimeout(r.Context(),25*time.Second);defer cancel();result,e:=a.verifyAPKHash(ctx,h,c);if e!=nil{writeJSON(w,502,map[string]string{"error":e.Error()});return};rec.Sources=appendOnce(rec.Sources,"VirusTotal file report");if !strings.Contains(rec.Result,result){rec.Result+=" | "+result}}
  if !a.saveAPK(rec){writeJSON(w,409,map[string]string{"error":"APK metadata store is full."});return}
  writeJSON(w,200,rec)
 })
}

func usableIP(s string)bool{
 a,e:=netip.ParseAddr(s);if e!=nil{return false};a=a.Unmap()
 if !a.IsGlobalUnicast()||a.IsPrivate()||a.IsLoopback()||a.IsLinkLocalUnicast(){return false}
 for _,raw:=range []string{"0.0.0.0/8","100.64.0.0/10","192.0.0.0/24","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","240.0.0.0/4","2001:db8::/32"}{p:=netip.MustParsePrefix(raw);if p.Contains(a){return false}}
 return true
}
func parseDNS(data []byte)(ips,cnames,ns []string,status int,e error){
 var r struct{Status *int;Answer []struct{Type int;Data string}}
 if json.Unmarshal(data,&r)!=nil||r.Status==nil{return nil,nil,nil,0,errors.New("Invalid DNS response")}
 status=*r.Status
 for _,a:=range r.Answer{
  switch a.Type{case 1,28:
   if usableIP(a.Data)&&len(ips)<8{ip,_:=netip.ParseAddr(a.Data);ips=appendOnce(ips,ip.Unmap().String())}
  case 5,2:
   h:=strings.ToLower(strings.TrimSuffix(a.Data,"."));if validHostname(h){if a.Type==5&&len(cnames)<8{cnames=appendOnce(cnames,h)}else if a.Type==2&&len(ns)<8{ns=appendOnce(ns,h)}}
  }
 };return
}
func (a *App) dnsInfra(ctx context.Context,h string)(InfraRecord,error){
 out:=InfraRecord{Domain:h,Updated:now()}
 ok:=0;bad:=0
 for _,typ:=range []string{"A","AAAA","CNAME","NS"}{
  if ctx.Err()!=nil{return out,ctx.Err()}
  b,e:=get(ctx,a.client,"https://dns.google/resolve?name="+url.QueryEscape(h)+"&type="+typ)
  if e!=nil{bad++;continue}
  ips,cnames,ns,status,e:=parseDNS(b);if e!=nil||(status!=0&&status!=3){bad++;continue};ok++
  for _,v:=range ips{if len(out.IPs)<8{out.IPs=appendOnce(out.IPs,v)}}
  for _,v:=range cnames{if len(out.CNAME)<8{out.CNAME=appendOnce(out.CNAME,v)}}
  for _,v:=range ns{if len(out.NS)<8{out.NS=appendOnce(out.NS,v)}}
 }
 if ok==0{return out,errors.New("All DNS queries failed")};out.Status="DNS observation complete";if bad>0{out.Status="Partial DNS observation"};return out,nil
}
func parseRouting(data []byte,ip string)(RouteInfo,error){
 out:=RouteInfo{IP:ip}
 var r struct{Status string;Data struct{ASNs []json.RawMessage;Prefix string}}
 if json.Unmarshal(data,&r)!=nil||r.Status!="ok"{return out,errors.New("Invalid RIPEstat routing response")}
 if r.Data.Prefix!=""{_,p,e:=net.ParseCIDR(r.Data.Prefix);if e!=nil||!p.Contains(net.ParseIP(ip)){return out,errors.New("RIPEstat prefix did not match queried IP")};out.Prefix=p.String()}
 for _,raw:=range r.Data.ASNs{
  var s string;if json.Unmarshal(raw,&s)!=nil{s=string(raw)}
  s=strings.TrimPrefix(strings.ToUpper(s),"AS");n,e:=strconv.ParseUint(s,10,32)
  if e==nil&&n>0&&len(out.ASN)<4{out.ASN=appendOnce(out.ASN,fmt.Sprintf("AS%d",n))}
 };return out,nil
}
func (a *App) routeInfo(ctx context.Context,ip string,holders map[string]string)(RouteInfo,error){
 data,e:=get(ctx,a.client,"https://stat.ripe.net/data/network-info/data.json?resource="+url.QueryEscape(ip));if e!=nil{return RouteInfo{},e}
 r,e:=parseRouting(data,ip);if e!=nil{return r,e}
 for _,asn:=range r.ASN{
  if h,ok:=holders[asn];ok{if h!=""{r.Holders=appendOnce(r.Holders,h)};continue}
  if len(holders)>=16{continue}
  b,e:=get(ctx,a.client,"https://stat.ripe.net/data/as-overview/data.json?resource="+url.QueryEscape(asn))
  var v struct{Status string;Data struct{Holder string}};h:=""
  if e==nil&&json.Unmarshal(b,&v)==nil&&v.Status=="ok"{h=cleanMetadata(v.Data.Holder,150)}
  holders[asn]=h;if h!=""{r.Holders=appendOnce(r.Holders,h)}
 };return r,nil
}
func (a *App) scanInfra(ctx context.Context,c Config){
 if ctx.Err()!=nil{return}
 if !c.Enabled[srcInfra]||!c.Enrich{state:="Disabled";if c.Enabled[srcInfra]{state="Opt-in required"};a.health(srcInfra,state,"Enable infrastructure DNS and external verification to share observed hostnames",0);if c.Enabled[srcRIPE]{a.health(srcRIPE,state,"Infrastructure DNS and external verification are required",0)}else{a.health(srcRIPE,"Disabled","Optional RIPEstat routing",0)};return}
 if !a.eligible(srcInfra,30*time.Minute){return};a.fetched(srcInfra)
 a.mu.Lock();fs:=[]Finding{};for _,f:=range a.store.Findings{if f.Status!="Reviewed: benign"&&validHostname(f.Domain){fs=append(fs,f)}};a.mu.Unlock()
 sort.Slice(fs,func(i,j int)bool{return fs[i].Score>fs[j].Score})
 selected:=map[string]bool{};hosts:=[]string{}
 a.mu.Lock();for _,f:=range fs{if selected[f.Domain]{continue};selected[f.Domain]=true;v,ok:=a.store.Infrastructure[f.Domain];t,_:=time.Parse(time.RFC3339,v.Updated);if !ok||time.Since(t)>24*time.Hour||(c.Enabled[srcRIPE]&&len(v.IPs)>0&&len(v.Routes)==0){hosts=append(hosts,f.Domain)};if len(hosts)>=8{break}};a.mu.Unlock()
 if len(hosts)==0{a.health(srcInfra,"Idle","No new or stale observed hosts awaiting infrastructure refresh",0);if c.Enabled[srcRIPE]{a.health(srcRIPE,"Idle","No new routing checks",0)}else{a.health(srcRIPE,"Disabled","Optional RIPEstat routing",0)};return}
 a.health(srcInfra,"Running","Checking bounded A, AAAA, CNAME and NS records through Google DNS",0)
 if c.Enabled[srcRIPE]{a.health(srcRIPE,"Running","Checking announcing ASN and holder through RIPEstat",0)}else{a.health(srcRIPE,"Disabled","Optional RIPEstat routing",0)}
 done,dnsBad,routeBad,routeDone:=0,0,0,0;cached:=map[string]RouteInfo{};holders:=map[string]string{}
 for _,h:=range hosts{
  if ctx.Err()!=nil{return}
  rec,e:=a.dnsInfra(ctx,h);if e!=nil{dnsBad++;continue};if strings.HasPrefix(rec.Status,"Partial"){dnsBad++}
  if c.Enabled[srcRIPE]{for i,ip:=range rec.IPs{if i>=2{break};if ctx.Err()!=nil{return};route,ok:=cached[ip];if !ok{route,e=a.routeInfo(ctx,ip,holders);if e!=nil{routeBad++;continue};cached[ip]=route;routeDone++};rec.Routes=append(rec.Routes,route)}}
  a.mu.Lock();if a.store.Infrastructure==nil{a.store.Infrastructure=map[string]InfraRecord{}};a.store.Infrastructure[h]=rec;a.saveLocked();a.mu.Unlock();done++
  if !pause(ctx,time.Second){return}
 }
 state:="Connected";if done==0&&dnsBad>0{state="Error"}else if dnsBad>0{state="Partial"}
 a.health(srcInfra,state,fmt.Sprintf("%d hosts observed; %d failed/partial; no direct host connections",done,dnsBad),done)
 if c.Enabled[srcRIPE]{state="Connected";if routeDone==0&&routeBad>0{state="Error"}else if routeBad>0{state="Partial"};a.health(srcRIPE,state,fmt.Sprintf("%d unique public IP routing records; %d failures",routeDone,routeBad),routeDone)}
}
func clusters(records []InfraRecord)[]InfraCluster{
 type pair struct{kind,value string}; by:=map[pair]map[string]bool{}
 nowThreshold:=time.Now().Add(-48*time.Hour)
 for _,r:=range records{
  t,e:=time.Parse(time.RFC3339,r.Updated);if e!=nil||t.Before(nowThreshold){continue}
  for _,p:=range []struct{kind string;values []string}{{"Shared public IP",r.IPs},{"Shared CNAME",r.CNAME},{"Shared nameserver",r.NS}}{
   for _,v:=range p.values{k:=pair{p.kind,v};if by[k]==nil{by[k]=map[string]bool{}};by[k][r.Domain]=true}
  }
 }
 out:=[]InfraCluster{};for k,set:=range by{if len(set)<2{continue};ds:=[]string{};for h:=range set{ds=append(ds,defang(h))};sort.Strings(ds);out=append(out,InfraCluster{k.kind,defang(k.value),ds})}
 sort.Slice(out,func(i,j int)bool{if len(out[i].Domains)==len(out[j].Domains){return out[i].Indicator<out[j].Indicator};return len(out[i].Domains)>len(out[j].Domains)})
 if len(out)>100{out=out[:100]};return out
}
func (a *App) apkSummaryLocked()[]APKLead{
 out:=[]APKLead{};for _,r:=range a.store.APKs{out=append(out,r)}
 sort.Slice(out,func(i,j int)bool{return out[i].Updated>out[j].Updated});return out
}
func (a *App) infraSummaryLocked()([]InfraRecord,[]InfraCluster){
 raw:=[]InfraRecord{};for _,r:=range a.store.Infrastructure{raw=append(raw,r)}
 links:=clusters(raw);out:=[]InfraRecord{}
 for _,r:=range raw{r.Domain=defang(r.Domain);r.IPs=append([]string{},r.IPs...);r.NS=append([]string{},r.NS...);r.CNAME=append([]string{},r.CNAME...)
  for i,v:=range r.IPs{r.IPs[i]=defang(v)};for i,v:=range r.NS{r.NS[i]=defang(v)};for i,v:=range r.CNAME{r.CNAME[i]=defang(v)}
  // Route objects are copied before defanging so stored IPs remain canonical.
  r.Routes=append([]RouteInfo{},r.Routes...);for i:=range r.Routes{r.Routes[i].IP=defang(r.Routes[i].IP);r.Routes[i].Prefix=defang(r.Routes[i].Prefix)}
  out=append(out,r)
 }
 sort.Slice(out,func(i,j int)bool{return out[i].Updated>out[j].Updated});return out,links
}
