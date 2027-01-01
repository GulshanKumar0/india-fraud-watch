package main

import (
 "context"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "net/url"
 "os"
 "path/filepath"
 "regexp"
 "sort"
 "strings"
 "time"
 "unicode/utf8"
)

const (
 srcBreach = "Ransomware.live reports"
 srcAI = "Optional AI summaries"
 srcAlerts = "Telegram alert delivery"
)
var finalSources=[]string{srcBreach,srcAI,srcAlerts}

type BreachReport struct{
 ID string `json:"id"`
 Organization string `json:"organization"`
 Domain string `json:"domain"`
 Sector string `json:"sector"`
 Reported string `json:"reported"`
 Source string `json:"source"`
 Label string `json:"label"`
 Reference string `json:"reference"`
 Finance bool `json:"finance"`
 Updated string `json:"updated"`
}
type Assessment struct{
 Domain string `json:"domain"`
 Brand string `json:"brand"`
 Category string `json:"category"`
 Priority int `json:"priority"`
 EvidenceCount int `json:"evidenceCount"`
 SourceCount int `json:"sourceCount"`
 SocialLinks int `json:"socialLinks"`
 BreachLinks int `json:"breachLinks"`
 SharedLinks int `json:"sharedLinks"`
 FirstSeen string `json:"firstSeen"`
 LastSeen string `json:"lastSeen"`
 ReviewedBenign bool `json:"reviewedBenign"`
 Reasons []string `json:"reasons"`
}
type CaseEvidence struct{
 Kind string `json:"kind"`
 Reference string `json:"reference"`
 Summary string `json:"summary"`
 Added string `json:"added"`
 SHA256 string `json:"sha256"`
}
type CaseEvent struct{At string `json:"at"`; Action string `json:"action"`; Detail string `json:"detail"`}
type CaseRecord struct{
 ID string `json:"id"`
 Title string `json:"title"`
 Status string `json:"status"`
 Created string `json:"created"`
 Updated string `json:"updated"`
 Evidence []CaseEvidence `json:"evidence"`
 Timeline []CaseEvent `json:"timeline"`
}
type CycleMetric struct{
 At string `json:"at"`
 Domains int `json:"domains"`
 High int `json:"high"`
 APKs int `json:"apks"`
 Reports int `json:"reports"`
}
var modelID=regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,80}$`)
var chatID=regexp.MustCompile(`^-?[0-9]{1,20}$`)

func validateFinalConfig(c *Config)error{
 if c.AIModel==""{c.AIModel="gpt-5-mini"}
 if !modelID.MatchString(c.AIModel){return errors.New("Enter a valid API model ID.")}
 c.AlertChat=strings.TrimSpace(c.AlertChat)
 if c.AlertChat!=""&&!chatID.MatchString(c.AlertChat){return errors.New("Alert Chat ID must be a numeric authorized Telegram chat ID.")}
 if c.Enabled[srcAlerts]&&c.AlertOptIn&&c.AlertChat==""{return errors.New("Enter the authorized Telegram alert Chat ID.")}
 return nil
}
func digest(s string)string{return fmt.Sprintf("%x",sha256.Sum256([]byte(s)))}
func randomID()(string,error){b:=make([]byte,12);if _,err:=rand.Read(b);err!=nil{return "",err};return hex.EncodeToString(b),nil}
func shortText(s string,n int)string{r:=[]rune(strings.TrimSpace(s));if len(r)>n{r=r[:n]};return strings.TrimSpace(string(r))}
func financeSector(s string)bool{
 p:=normalizePhrase(s)
 for _,t:=range []string{"bank","banking","finance","financial","insurance","fintech","payment","credit union","financial services"}{
  if strings.Contains(" "+p+" "," "+t+" "){return true}
 };return false
}
func reportHost(s string)string{
 s=strings.ToLower(strings.TrimSpace(s));if s==""||len(s)>300{return ""}
 if !strings.Contains(s,"://"){s="https://"+s}
 _,h,ok:=validURL(s);if !ok{return ""};return h
}
func parseBreachReports(data []byte)([]BreachReport,error){
 var response struct{
  Victims []struct{
   ID string; Country string; Victim string; Name string; Group string; Website string; Activity string; Sector string; Discovered string
   PostTitle string `json:"post_title"`
  }
 }
 if json.Unmarshal(data,&response)!=nil||response.Victims==nil{return nil,errors.New("Invalid reported-victim API response")}
 out:=[]BreachReport{}
 for _,v:=range response.Victims{
  if len(out)>=1000{break}
  if !strings.EqualFold(v.Country,"IN")&&!strings.EqualFold(v.Country,"India"){continue}
  org:=v.Victim;if org==""{org=v.Name};if org==""{org=v.PostTitle}
  host:=reportHost(v.Website);if org==""&&host!=""{org=host};if org==""{org="Reported organization (name unavailable)"}
  org=cleanMetadata(org,160)
  sector:=v.Activity;if sector==""{sector=v.Sector};sector=cleanMetadata(sector,80)
  date:=cleanMetadata(v.Discovered,40);if v.ID==""&&host==""&&org=="Reported organization (name unavailable)"{continue}
  identity:=v.ID;if identity==""{identity=host+"|"+org+"|"+date+"|"+v.Group}
  label:="Third-party ransomware claim; not independently verified"
  if v.Group!=""{label+="; reported group: "+cleanMetadata(v.Group,80)}
  // Do not retain leak URLs, screenshots, descriptions, stolen data, ransom notes
  // or links to an actor's infrastructure; never fetch the reported organization.
  out=append(out,BreachReport{digest("ransomware.live|"+identity),org,host,sector,date,srcBreach,label,"https://www.ransomware.live/",financeSector(sector+" "+org),now()})
 }
 return out,nil
}
func (a *App) scanBreaches(ctx context.Context,c Config){
 if ctx.Err()!=nil{return}
 if !c.Enabled[srcBreach]{a.health(srcBreach,"Disabled","Optional public reporting feed",0);return}
 if c.Keys[srcBreach]==""{a.health(srcBreach,"Key required","Configure an authorized Ransomware.live API-PRO key",0);return}
 if !a.eligible(srcBreach,6*time.Hour){return}
 a.fetched(srcBreach);a.health(srcBreach,"Running","Collecting published Indian organization claims; no onion access",0)
 stamp:=time.Now().UTC();dates:=[]time.Time{stamp,time.Date(stamp.Year(),stamp.Month(),1,0,0,0,0,time.UTC).AddDate(0,-1,0)}
 good,bad,retained,financial:=0,0,0,0
 failures:=[]string{}
 for _,d:=range dates{
  if ctx.Err()!=nil{return}
  q:=url.Values{"country":{"IN"},"year":{fmt.Sprint(d.Year())},"month":{fmt.Sprintf("%02d",d.Month())}}
  data,code,e:=request(ctx,a.client,"GET","https://api-pro.ransomware.live/victims/?"+q.Encode(),nil,map[string]string{"X-API-KEY":c.Keys[srcBreach]})
  if e!=nil{bad++;failures=append(failures,d.Format("2006-01")+": "+e.Error());if code==401||code==403||code==429||code==407{break};continue}
  records,e:=parseBreachReports(data);if e!=nil{bad++;failures=append(failures,d.Format("2006-01")+": "+e.Error());continue};good++
  a.mu.Lock();if a.store.Breaches==nil{a.store.Breaches=map[string]BreachReport{}}
  for _,r:=range records{
   if _,ok:=a.store.Breaches[r.ID];!ok&&len(a.store.Breaches)>=5000{continue}
   a.store.Breaches[r.ID]=r;retained++;if r.Finance{financial++}
  };a.saveLocked();a.mu.Unlock()
 }
 state:="Connected";if good==0&&bad>0{state="Error"}else if bad>0{state="Partial"}
 detail:=fmt.Sprintf("%d month queries succeeded; %d failed; %d India claims seen; %d financial-sector term matches",good,bad,retained,financial)
 if len(failures)>0{detail+=". "+strings.Join(failures," | ")+". Provider: api-pro.ransomware.live/victims/ (HTTPS). Scheduled retry after the 6-hour source interval."}
 a.health(srcBreach,state,detail,retained)
}
func (a *App) breachSummaryLocked()[]BreachReport{
 rows:=[]BreachReport{};for _,v:=range a.store.Breaches{v.Domain=defang(v.Domain);v.Reference=defang(v.Reference);rows=append(rows,v)}
 sort.Slice(rows,func(i,j int)bool{if rows[i].Reported==rows[j].Reported{return rows[i].ID<rows[j].ID};return rows[i].Reported>rows[j].Reported});return rows
}

func classifyFinding(f Finding)string{
 // Evidence-first categories; no claims about a person or actual criminal guilt.
 for _,r:=range f.Reasons{
  if strings.HasPrefix(r,"Login/verification"){return "Credential / KYC impersonation"}
 }
 if strings.Contains(f.Verification["Archived form evidence"],"password field: true")||strings.Contains(f.Verification["Archived form evidence"],"OTP field hint: true"){return "Credential / KYC impersonation"}
 for _,r:=range f.Reasons{if strings.HasPrefix(r,"Payment-related"){return "Payment impersonation"}}
 if strings.Contains(f.Verification["Archived form evidence"],"payment field hint: true"){return "Payment impersonation"}
 for _,s:=range f.Sources{if s=="URLhaus"{return "Malware-delivery lead"}}
 for _,r:=range f.Reasons{if strings.HasPrefix(r,"Observed hostname resembles"){return "Banking lookalike domain"}}
 return "Banking brand impersonation lead"
}
func (a *App) assessmentsLocked()[]Assessment{
 type agg struct{row Assessment;sourceSet map[string]bool;allBenign bool;best int}
 by:=map[string]*agg{}
 for _,f:=range a.store.Findings{
  if f.Domain==""{continue};h:=defang(f.Domain)
  x,ok:=by[h];if !ok{x=&agg{row:Assessment{Domain:h,FirstSeen:f.First,LastSeen:f.Last},sourceSet:map[string]bool{},allBenign:true,best:-1};by[h]=x}
  x.row.EvidenceCount++;if f.Status!="Reviewed: benign"{x.allBenign=false;if f.Score>x.best||(f.Score==x.best&&f.Brand<x.row.Brand){x.best=f.Score;x.row.Brand=f.Brand;x.row.Category=classifyFinding(f)}}
  if f.First!=""&&(x.row.FirstSeen==""||f.First<x.row.FirstSeen){x.row.FirstSeen=f.First}
  if f.Last>x.row.LastSeen{x.row.LastSeen=f.Last}
  for _,s:=range f.Sources{x.sourceSet[s]=true}
  if x.row.Brand==""{x.row.Brand=f.Brand;x.row.Category=classifyFinding(f)}
 }
 // Social matches are transient. Only existing exact domain references are
 // counted; co-mentions and shared hosting are not identity attribution.
 for _,s:=range a.socialSummaryLocked(){for _,h:=range s.KnownDomains{if x:=by[h];x!=nil{x.row.SocialLinks++}}}
 for _,r:=range a.store.Breaches{if x:=by[defang(r.Domain)];x!=nil&&r.Domain!=""{x.row.BreachLinks++}}
 raw:=[]InfraRecord{};for _,v:=range a.store.Infrastructure{raw=append(raw,v)}
 for _,g:=range clusters(raw){for _,h:=range g.Domains{if x:=by[h];x!=nil{x.row.SharedLinks++}}}
 out:=[]Assessment{}
 for _,x:=range by{
  r:=x.row;r.SourceCount=len(x.sourceSet);r.ReviewedBenign=x.allBenign
  if x.allBenign{r.Priority=0;r.Reasons=[]string{"All associated URL findings marked benign by analyst."}}else{
   r.Priority=max(0,x.best)
   r.Reasons=[]string{fmt.Sprintf("Highest non-benign URL evidence score: %d",r.Priority),fmt.Sprintf("%d distinct configured source labels; %d URL findings grouped",r.SourceCount,r.EvidenceCount)}
   if r.SocialLinks>0{r.Reasons=append(r.Reasons,"An existing exact domain was referenced in session-local public social leads; context may be benign.")}
   if r.BreachLinks>0{r.Reasons=append(r.Reasons,"Reported organization domain also appears in the breach report list; do not infer a causal relationship.")}
   if r.SharedLinks>0{r.Reasons=append(r.Reasons,"Shared infrastructure observed; CDNs and hosting are often shared, no score boost.")}
  }
  out=append(out,r)
 }
 sort.Slice(out,func(i,j int)bool{if out[i].Priority==out[j].Priority{return out[i].Domain<out[j].Domain};return out[i].Priority>out[j].Priority})
 return out
}
func (a *App) refreshAIHealth(c Config){
 if !c.Enabled[srcAI]{a.health(srcAI,"Disabled","Local heuristic prioritization still works",0);return}
 if !c.AIOptIn{a.health(srcAI,"Opt-in required","Authorize aggregate-only external AI summaries",0);return}
 if c.Keys[srcAI]==""{a.health(srcAI,"Key required","Configure an authorized OpenAI API key",0);return}
 a.mu.Lock();h:=a.store.Health[srcAI];a.mu.Unlock()
 if h.State=="Connected"||h.State=="Error"{return}
 a.health(srcAI,"Ready","Manual aggregate-only AI summary; no automatic billable requests",0)
}
func aiMetrics(row Assessment)map[string]any{
 return map[string]any{"category":row.Category,"heuristic_priority":row.Priority,"url_evidence_count":row.EvidenceCount,"source_count":row.SourceCount,"public_reference_count":row.SocialLinks,"report_overlap_count":row.BreachLinks,"shared_infrastructure_count":row.SharedLinks,"all_reviewed_benign":row.ReviewedBenign}
}
func (a *App) aiSummary(ctx context.Context,row Assessment,c Config,language string)(string,error){
 if !socialLang(language){return "",errors.New("Choose a supported summary language")}
 // Only fixed enum, counts and boolean fields are sent. Never send identifiers,
 // domains, URLs, posts, evidence contents, case notes, or private records.
 input,_:=json.Marshal(aiMetrics(row))
 instr:="You are a defensive fraud triage summary assistant. Explain the supplied aggregate heuristic indicators in "+language+". Do not identify people, assert fraud, infer attribution, change the score, or invent evidence. Distinguish public claims and common shared hosting from proof. Provide a brief explanation and 2-3 safe analyst verification steps. Use only the provided counts and category."
 model:=c.AIModel;if model==""{model="gpt-5-mini"}
 body,_:=json.Marshal(map[string]any{"model":model,"instructions":instr,"input":string(input),"store":false,"max_output_tokens":1000})
 data,_,e:=request(ctx,a.client,"POST","https://api.openai.com/v1/responses",body,map[string]string{"Authorization":"Bearer "+c.Keys[srcAI],"Content-Type":"application/json"})
 if e!=nil{return "",e}
 var reply struct{Status string;Output []struct{Type string;Content []struct{Type string;Text string}}}
 if json.Unmarshal(data,&reply)!=nil||reply.Status!="completed"{return "",errors.New("AI provider response was incomplete or invalid")}
 texts:=[]string{};for _,v:=range reply.Output{if v.Type!="message"{continue};for _,t:=range v.Content{if t.Type=="output_text"&&t.Text!=""{texts=append(texts,t.Text)}}}
 result:=shortText(strings.Join(texts,"\n"),1800);if result==""{return "",errors.New("No AI summary returned")};return result,nil
}

func (e CaseEvidence) hash()string{
 b,_:=json.Marshal([4]string{e.Kind,e.Reference,e.Summary,e.Added});return digest(string(b))
}
func (a *App) evidenceLocked(kind,ref string)(CaseEvidence,error){
 e:=CaseEvidence{Kind:kind,Reference:ref,Added:now()}
 switch kind{
 case "URL":
  var f *Finding;for _,v:=range a.store.Findings{if defang(v.URL)==ref{vv:=v;f=&vv;break}};if f==nil{return e,errors.New("Existing URL finding not found")}
  // Store an inert reference and bounded summary, not query values or page data.
  u,_:=url.Parse(f.URL);if u==nil{return e,errors.New("Invalid finding URL")};u.RawQuery="";u.Fragment="";e.Reference=defang(u.String())
  e.Summary=fmt.Sprintf("Brand: %s | Heuristic score: %d | Sources: %s | Review: %s | First seen: %s | Last seen: %s",f.Brand,f.Score,strings.Join(f.Sources,", "),f.Status,f.First,f.Last)
 case "APK":
  r,ok:=a.store.APKs[ref];if !ok{return e,errors.New("Existing APK hash not found")}
  e.Summary=fmt.Sprintf("APK metadata: %s | Family: %s | Sources: %s | Result: %s",r.Name,r.Family,strings.Join(r.Sources,", "),r.Result)
 case "Report":
  r,ok:=a.store.Breaches[ref];if !ok{return e,errors.New("Existing reported incident not found")}
  e.Reference=r.ID
  e.Summary=fmt.Sprintf("Reported organization: %s | Sector: %s | Domain: %s | Published/discovered: %s | Source: %s | %s",r.Organization,r.Sector,defang(r.Domain),r.Reported,r.Source,r.Label)
 case "Infrastructure":
  var r *InfraRecord;for _,v:=range a.store.Infrastructure{if defang(v.Domain)==ref{vv:=v;r=&vv;break}};if r==nil{return e,errors.New("Existing infrastructure record not found")}
  asns:=[]string{};for _,v:=range r.Routes{for _,s:=range v.ASN{asns=appendOnce(asns,s)}}
  e.Summary=fmt.Sprintf("Passive DNS observation: %s | IPs: %s | CNAME: %s | NS: %s | Announcing ASNs: %s | Shared infrastructure is not attribution.",r.Updated,defang(strings.Join(r.IPs,", ")),defang(strings.Join(r.CNAME,", ")),defang(strings.Join(r.NS,", ")),strings.Join(asns,", "))
 default:return e,errors.New("Evidence type not supported; public social references remain session-local")
 }
 e.Summary=shortText(e.Summary,1600);e.SHA256=e.hash();return e,nil
}
func (a *App) caseSummaryLocked()[]CaseRecord{
 out:=[]CaseRecord{};for _,r:=range a.store.Cases{out=append(out,r)}
 sort.Slice(out,func(i,j int)bool{if out[i].Updated==out[j].Updated{return out[i].ID<out[j].ID};return out[i].Updated>out[j].Updated});return out
}
func (a *App) recordCycle(ctx context.Context,c Config){
 if ctx.Err()!=nil{return}
 a.mu.Lock()
 rows:=a.assessmentsLocked();high:=0
 for _,r:=range rows{if r.Priority>=70&&!r.ReviewedBenign{high++}}
 m:=CycleMetric{now(),len(rows),high,len(a.store.APKs),len(a.store.Breaches)}
 a.store.Cycles=append(a.store.Cycles,m);if len(a.store.Cycles)>180{a.store.Cycles=a.store.Cycles[len(a.store.Cycles)-180:]}
 a.saveLocked();a.mu.Unlock()
 a.refreshAIHealth(c);a.sendCycleAlert(ctx,c,rows)
}
func sendTelegramAlert(ctx context.Context,c Config,a *App,message string)error{
 if !c.Enabled[srcAlerts]||!c.AlertOptIn||!tgToken.MatchString(c.Keys[srcAlerts])||!chatID.MatchString(c.AlertChat){return errors.New("Enable Telegram alert delivery, authorize the destination, enter a dedicated bot token and numeric Chat ID")}
 if c.Keys[srcAlerts]==c.Keys[srcTelegram]{return errors.New("Use a separate alert bot token")};body,_:=json.Marshal(map[string]any{"chat_id":c.AlertChat,"text":message,"link_preview_options":map[string]bool{"is_disabled":true},"protect_content":true})
 data,_,e:=request(ctx,a.client,"POST","https://api.telegram.org/bot"+c.Keys[srcAlerts]+"/sendMessage",body,map[string]string{"Content-Type":"application/json"})
 if e!=nil{return e};var res struct{OK bool};if json.Unmarshal(data,&res)!=nil||!res.OK{return errors.New("Telegram did not confirm delivery")};return nil
}
func (a *App) sendCycleAlert(ctx context.Context,c Config,rows []Assessment){
 if ctx.Err()!=nil{return}
 if !c.Enabled[srcAlerts]{a.health(srcAlerts,"Disabled","Optional aggregate Telegram alerts",0);return}
 if !c.AlertOptIn||!tgToken.MatchString(c.Keys[srcAlerts])||!chatID.MatchString(c.AlertChat){a.health(srcAlerts,"Configuration required","Authorize destination; set dedicated bot token and numeric Chat ID",0);return}
 a.mu.Lock()
 if a.store.Alerted==nil{a.store.Alerted=map[string]bool{}}
 if t,e:=time.Parse(time.RFC3339,a.store.LastAlert);e==nil&&time.Since(t)<time.Hour{a.mu.Unlock();return}
 keys:=[]string{};for _,r:=range rows{
  if r.ReviewedBenign||r.Priority<70{continue}
  ts,e:=time.Parse(time.RFC3339,r.LastSeen);if e!=nil||time.Since(ts)>24*time.Hour{continue}
  id:=digest(r.Domain);if !a.store.Alerted[id]&&len(a.store.Alerted)+len(keys)<20000{keys=append(keys,id)}
 };a.mu.Unlock()
 if len(keys)==0{a.health(srcAlerts,"Idle","No new high-priority domain groups awaiting aggregate alert",0);return}
 // A count only; no victims, URLs, credentials, personal data or case notes.
 message:=fmt.Sprintf("India Fraud Watch: %d previously unalerted high-priority domain groups (heuristic leads, not confirmed fraud). Review your local dashboard. © Gulshan Kumar",len(keys))
 if e:=sendTelegramAlert(ctx,c,a,message);e!=nil{a.health(srcAlerts,"Error",e.Error(),0);return}
 a.mu.Lock();for _,k:=range keys{a.store.Alerted[k]=true};a.store.LastAlert=now();a.saveLocked();a.mu.Unlock()
 a.health(srcAlerts,"Connected","Aggregate alert delivery confirmed",len(keys))
}
func (a *App) createBackupLocked()(string,error){
 if a.readOnly{return "",errors.New("State is read-only; preserve the existing state file manually")}
 b,e:=json.MarshalIndent(a.store,"","  ");if e!=nil{return "",e}
 var verify Store;if e=json.Unmarshal(b,&verify);e!=nil{return "",e}
 name:="snapshot-v10-"+time.Now().UTC().Format("20060102-150405.000000000")+".json"
 file,e:=os.OpenFile(filepath.Join(a.dir,name),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if e!=nil{return "",e}
 _,e=file.Write(b);ce:=file.Close();if e==nil{e=ce};if e!=nil{os.Remove(filepath.Join(a.dir,name));return "",e}
 actual,e:=os.ReadFile(filepath.Join(a.dir,name));if e!=nil||digest(string(actual))!=digest(string(b)){os.Remove(filepath.Join(a.dir,name));return "",errors.New("Backup verification failed")}
 return name,nil
}
func (a *App) registerFinalRoutes(mux *http.ServeMux){
 mux.HandleFunc("/api/breaches/add",func(w http.ResponseWriter,r *http.Request){
  var x struct{Organization,Sector,Domain,Reported,Reference string;Public bool}
  if json.NewDecoder(r.Body).Decode(&x)!=nil||!x.Public||strings.TrimSpace(x.Organization)==""||utf8.RuneCountInString(x.Organization)>160||utf8.RuneCountInString(x.Sector)>80{
   writeJSON(w,400,map[string]string{"error":"Enter an organization and confirm this is an authorized public advisory, not stolen data."});return
  }
  t,e:=time.Parse("2006-01-02",x.Reported);if e!=nil||t.After(time.Now().AddDate(0,0,1)){writeJSON(w,400,map[string]string{"error":"Enter a valid advisory date."});return}
  u,e:=url.Parse(x.Reference);if e!=nil||u.Scheme!="https"||u.User!=nil||u.Port()!=""||len(x.Reference)>1000||!validHostname(strings.ToLower(u.Hostname()))||strings.HasSuffix(strings.ToLower(u.Hostname()),".onion")||strings.HasSuffix(strings.ToLower(u.Hostname()),".local"){writeJSON(w,400,map[string]string{"error":"Use a public HTTPS advisory reference, not an onion or private URL."});return}
  u.RawQuery="";u.Fragment="";h:=reportHost(x.Domain);if x.Domain!=""&&h==""{writeJSON(w,400,map[string]string{"error":"Enter an observed public organization hostname or leave blank."});return}
  id:=digest("manual|"+u.String()+"|"+x.Organization+"|"+x.Reported)
  rec:=BreachReport{id,cleanMetadata(x.Organization,160),h,cleanMetadata(x.Sector,80),x.Reported,"Analyst public advisory","Analyst-supplied public reference; independently verify",u.String(),financeSector(x.Sector+" "+x.Organization),now()}
  a.mu.Lock();defer a.mu.Unlock()
  if a.readOnly{writeJSON(w,409,map[string]string{"error":"Local state is read-only"});return}
  if a.store.Breaches==nil{a.store.Breaches=map[string]BreachReport{}}
  if _,ok:=a.store.Breaches[id];!ok&&len(a.store.Breaches)>=5000{writeJSON(w,409,map[string]string{"error":"Report store is full"});return}
  a.store.Breaches[id]=rec;a.saveLocked();writeJSON(w,200,map[string]bool{"saved":a.errs==""})
 })
 mux.HandleFunc("/api/ai/summary",func(w http.ResponseWriter,r *http.Request){
  var x struct{Domain,Language string}
  if json.NewDecoder(r.Body).Decode(&x)!=nil||!socialLang(x.Language){writeJSON(w,400,map[string]string{"error":"Select a domain group and summary language"});return}
  a.mu.Lock();c:=a.store.Config;ro:=a.readOnly
  if !c.Enabled[srcAI]||!c.AIOptIn||c.Keys[srcAI]==""||ro{a.mu.Unlock();writeJSON(w,400,map[string]string{"error":"Configure and authorize the optional AI source first"});return}
  var row Assessment;found:=false;for _,v:=range a.assessmentsLocked(){if v.Domain==x.Domain{row=v;found=true;break}}
  if !found{a.mu.Unlock();writeJSON(w,404,map[string]string{"error":"Domain group no longer exists"});return}
  if time.Since(a.store.LastFetch[srcAI])<30*time.Second{a.mu.Unlock();writeJSON(w,429,map[string]string{"error":"Wait 30 seconds between manual AI requests"});return}
  a.store.LastFetch[srcAI]=time.Now();a.saveLocked();a.mu.Unlock()
  ctx,cancel:=context.WithTimeout(r.Context(),25*time.Second);defer cancel();result,e:=a.aiSummary(ctx,row,c,x.Language)
  if e!=nil{a.health(srcAI,"Error",e.Error(),0);writeJSON(w,502,map[string]string{"error":e.Error()});return}
  a.health(srcAI,"Connected","Aggregate-only manual AI summary returned",1);writeJSON(w,200,map[string]string{"summary":result,"model":c.AIModel})
 })
 mux.HandleFunc("/api/case",func(w http.ResponseWriter,r *http.Request){
  var x struct{Action,ID,Title,Status,Kind,Ref,Note string}
  if json.NewDecoder(r.Body).Decode(&x)!=nil{writeJSON(w,400,map[string]string{"error":"Invalid case action"});return}
  a.mu.Lock();defer a.mu.Unlock()
  if a.readOnly{writeJSON(w,409,map[string]string{"error":"Local state is read-only"});return}
  if a.store.Cases==nil{a.store.Cases=map[string]CaseRecord{}}
  if x.Action=="create"{
   title:=strings.TrimSpace(x.Title);if title==""||utf8.RuneCountInString(title)>120||len(a.store.Cases)>=500{writeJSON(w,400,map[string]string{"error":"Enter a case title (max 120 characters); up to 500 cases"});return}
   id,e:=randomID();if e!=nil{writeJSON(w,500,map[string]string{"error":"Could not create case ID"});return}
   at:=now();record:=CaseRecord{ID:id,Title:title,Status:"Open",Created:at,Updated:at,Evidence:[]CaseEvidence{},Timeline:[]CaseEvent{{at,"Created","Case created locally"}}}
   a.store.Cases[id]=record;a.saveLocked();writeJSON(w,200,record);return
  }
  record,ok:=a.store.Cases[x.ID];if !ok{writeJSON(w,404,map[string]string{"error":"Case not found"});return}
  if len(record.Timeline)>=200{writeJSON(w,409,map[string]string{"error":"Case timeline limit reached"});return}
  at:=now()
  switch x.Action{
  case "status":
   if x.Status!="Open"&&x.Status!="In review"&&x.Status!="Closed"{writeJSON(w,400,map[string]string{"error":"Invalid case status"});return}
   record.Status=x.Status;record.Timeline=append(record.Timeline,CaseEvent{at,"Status changed",x.Status})
  case "note":
   if strings.TrimSpace(x.Note)==""||utf8.RuneCountInString(x.Note)>1200{writeJSON(w,400,map[string]string{"error":"Enter a non-sensitive note of up to 1200 characters"});return}
   record.Timeline=append(record.Timeline,CaseEvent{at,"Analyst note",strings.TrimSpace(x.Note)})
  case "attach":
   if len(record.Evidence)>=100{writeJSON(w,409,map[string]string{"error":"Case evidence limit reached"});return}
   ev,e:=a.evidenceLocked(x.Kind,x.Ref);if e!=nil{writeJSON(w,400,map[string]string{"error":e.Error()});return}
   for _,old:=range record.Evidence{if old.Kind==ev.Kind&&old.Reference==ev.Reference&&old.Summary==ev.Summary{writeJSON(w,200,record);return}}
   record.Evidence=append(record.Evidence,ev);record.Timeline=append(record.Timeline,CaseEvent{at,"Evidence attached",ev.Kind+" — "+ev.Reference})
  default:writeJSON(w,400,map[string]string{"error":"Unsupported case action"});return
  }
  record.Updated=at;a.store.Cases[x.ID]=record;a.saveLocked();writeJSON(w,200,record)
 })
 mux.HandleFunc("/api/backup",func(w http.ResponseWriter,r *http.Request){
  a.mu.Lock();defer a.mu.Unlock()
  name,e:=a.createBackupLocked();if e!=nil{writeJSON(w,500,map[string]string{"error":e.Error()});return}
  writeJSON(w,200,map[string]string{"file":name,"location":a.dir})
 })
 mux.HandleFunc("/api/alerts/test",func(w http.ResponseWriter,r *http.Request){
  a.mu.Lock();c:=a.store.Config;ro:=a.readOnly;running:=a.running;key:=c.Keys[srcAlerts];dest:=c.AlertChat;a.mu.Unlock()
  if ro||running{writeJSON(w,409,map[string]string{"error":"Stop monitoring before testing alert delivery"});return}
  if key==c.Keys[srcTelegram]&&key!=""{writeJSON(w,400,map[string]string{"error":"Use a separate Telegram bot token for alerts and channel polling"});return}
  ctx,cancel:=context.WithTimeout(r.Context(),25*time.Second);defer cancel()
  if e:=sendTelegramAlert(ctx,c,a,"India Fraud Watch: authorized test alert. © Gulshan Kumar");e!=nil{a.health(srcAlerts,"Error",e.Error(),0);writeJSON(w,502,map[string]string{"error":e.Error()});return}
  a.health(srcAlerts,"Connected","Test delivery confirmed",1);writeJSON(w,200,map[string]string{"status":"Test delivery confirmed for configured chat","chat":dest})
 })
}
