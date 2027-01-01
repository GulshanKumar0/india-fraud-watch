package main

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "strings"
)

// Only fixed diagnostic strings are returned. Raw transport errors can include
// credential-bearing URLs, proxy addresses or provider response data.
func providerConnectionError(err error) error {
 var dns *net.DNSError
 var cert *tls.CertificateVerificationError
 var unknown x509.UnknownAuthorityError
 var invalid x509.CertificateInvalidError
 var hostname x509.HostnameError
 var record tls.RecordHeaderError
 var timeout net.Error
 switch {
 case errors.Is(err,context.Canceled):
  return errors.New("provider request cancelled")
 case errors.Is(err,context.DeadlineExceeded):
  return errors.New("provider request timed out; check connection and retry later")
 case errors.As(err,&cert), errors.As(err,&unknown), errors.As(err,&invalid), errors.As(err,&hostname):
  return errors.New("HTTPS certificate verification failed; check Windows date/time, trusted certificates or corporate proxy")
 case errors.As(err,&record), strings.Contains(strings.ToLower(err.Error()),"server gave http response to https client"):
  return errors.New("HTTPS/TLS protocol mismatch; check proxy and provider HTTPS endpoint")
 case errors.As(err,&dns):
  return errors.New("DNS lookup failed; check internet connection and DNS resolver")
 case errors.As(err,&timeout)&&timeout.Timeout():
  return errors.New("provider connection timed out; check connection and retry later")
 case strings.Contains(strings.ToLower(err.Error()),"proxyconnect"):
  return errors.New("proxy connection failed; check proxy configuration")
 default:
  return errors.New("provider connection failed; check firewall, proxy, internet and provider availability")
 }
}

func providerHTTPError(code int) error {
 detail:=""
 switch code {
 case 301,302,303,307,308:
  detail="redirect refused or unsupported; HTTPS and same-provider redirect limits protect API keys"
 case http.StatusBadRequest:
  detail="provider rejected request parameters"
 case http.StatusUnauthorized:
  detail="provider rejected API authentication; verify configured key"
 case http.StatusForbidden:
  detail="access forbidden; check API subscription, permissions or network policy"
 case http.StatusNotFound:
  detail="provider endpoint not found; check API version and path"
 case http.StatusProxyAuthRequired:
  detail="proxy authentication required"
 case http.StatusTooManyRequests:
  detail="provider rate limit reached; wait before retrying"
 default:
  if code>=500&&code<=599{detail="provider server unavailable or experiencing an error"}
 }
 if detail==""{return fmt.Errorf("provider returned HTTP %d",code)}
 return fmt.Errorf("provider returned HTTP %d: %s",code,detail)
}


// Keep download errors actionable without exposing the request URL (some
// providers include their API key in that URL).
func providerReadError(err error) error {
 var timeout net.Error
 switch{
 case errors.Is(err,context.Canceled):
  return errors.New("provider response read cancelled")
 case errors.Is(err,context.DeadlineExceeded),errors.As(err,&timeout)&&timeout.Timeout():
  return errors.New("provider response read timed out; check connection and retry at the next source interval")
 case errors.Is(err,io.ErrUnexpectedEOF):
  return errors.New("provider response ended before the download completed; retry at the next source interval")
 default:
  return errors.New("provider response read failed; download interrupted or invalid; check connection and retry at the next source interval")
 }
}
