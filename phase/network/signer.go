package network

import (
	"net/http"
	"sync/atomic"
)

// RequestSigner is called with each request this package sends, once its
// headers are set and just before it goes out. It may add headers of its
// own, such as a proof that the caller holds the key a token is pinned to
// (see the dpop package).
//
// A signer never stops a request: when it returns an error, or panics, the
// request is sent as the signer left it.
type RequestSigner func(req *http.Request) error

var requestSigner atomic.Pointer[RequestSigner]

// SetRequestSigner registers the one signer for every request this package
// sends, replacing any earlier one. nil removes it. With no signer set,
// requests go out exactly as they did before this hook existed.
func SetRequestSigner(signer RequestSigner) {
	if signer == nil {
		requestSigner.Store(nil)
		return
	}
	requestSigner.Store(&signer)
}

// signRequest runs the registered signer, if there is one.
func signRequest(req *http.Request) {
	signer := requestSigner.Load()
	if signer == nil || req == nil {
		return
	}
	// A signer that panics must not take the request, or the program, with it.
	defer func() { _ = recover() }()
	_ = (*signer)(req)
}

// send is the one place a request leaves this package: the signer sees it
// with every header in place, then the client sends it.
func send(client *http.Client, req *http.Request) (*http.Response, error) {
	signRequest(req)
	return client.Do(req)
}
