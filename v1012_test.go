package main

import (
 "context"
 "net/http"
 "strings"
 "testing"
 "time"
)

func TestV1012OpenPhishFeed(t *testing.T){
 client:=&http.Client{Transport:mockTransport(func(r *http.Request)(*http.Response,error){
  if r.URL.String()!=openPhishFeedURL||r.URL.Scheme!="https"||r.Header.Get("Authorization")!=""||r.Header.Get("X-API-Key")!=""{t.Fatal("unexpected feed request")}
  return mockJSON("https://sbi-kyc.example/\n"),nil
 })}
 items,e:=fetchOpenPhish(context.Background(),client)
 if e!=nil||len(items)!=1||items[0].URL!="https://sbi-kyc.example/"{t.Fatalf("invalid feed results: %v %v",items,e)}
 client.Transport=mockTransport(func(r *http.Request)(*http.Response,error){v:=mockJSON("");v.StatusCode=302;return v,nil})
 _,e=fetchOpenPhish(context.Background(),client)
 if e==nil||!strings.Contains(e.Error(),"OpenPhish feed: raw.githubusercontent.com"){t.Fatal("missing new endpoint diagnostic")}
}

func TestV1012OpenPhishRetry(t *testing.T){
 for _,tc:=range []struct{detail string;retry bool}{
  {"provider returned HTTP 302",true},
  {"provider returned HTTP 302: redirect refused; OpenPhish feed: raw.githubusercontent.com",false},
  {"provider returned HTTP 429",false},
 }{
  dir:=t.TempDir();a:=newApp(dir);a.store.LastFetch["OpenPhish"]=time.Now();a.store.Health["OpenPhish"]=Health{State:"Error",Detail:tc.detail};a.store.Config.Keys["VirusTotal"]="fixture";a.saveLocked()
  b:=newApp(dir)
  if b.eligible("OpenPhish",12*time.Hour)!=tc.retry||b.store.Config.Keys["VirusTotal"]!="fixture"{t.Fatalf("incorrect retry or state handling: %s",tc.detail)}
 }
}
