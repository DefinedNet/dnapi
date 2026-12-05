package message

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// DNClient API message types
const (
	CheckForUpdate  = "CheckForUpdate"
	DoUpdate        = "DoUpdate"
	DoConfigUpdate  = "DoConfigUpdate"
	LongPollWait    = "LongPollWait"
	CommandResponse = "CommandResponse"
	Reauthenticate  = "Reauthenticate"
	Unenroll        = "Unenroll"
)

// EndpointV1 is the version 1 DNClient API endpoint.
const EndpointV1 = "/v1/dnclient"

// RequestV1 is the version 1 DNClient request message.
// Ver is always 1, HostID is the calling dnclient hostID.
// Msg is a base64-encoded message, and Signature is a signature
// over the message by the host key of the network's curve, which can
// be verified using the host's previously enrolled public key.
type RequestV1 struct {
	Version   int    `json:"version"`
	HostID    string `json:"hostID"`
	Counter   uint   `json:"counter"`
	Message   string `json:"message"`
	Signature []byte `json:"signature"`
}

// RequestWrapper wraps a DNClient request message. It consists of a
// type and value, with the type string indicating how to interpret the value blob.
// A request with a Nonce asks for a version 2 SignedResponse that echoes it.
type RequestWrapper struct {
	Type      string    `json:"type"`
	Value     []byte    `json:"value"`
	Timestamp time.Time `json:"timestamp"`
	Nonce     []byte    `json:"nonce,omitempty"`
}

// SignedResponseWrapper contains a response message and a signature to validate inside "data."
type SignedResponseWrapper struct {
	Data SignedResponse `json:"data"`
}

// SignedResponse contains a response message and a signature to validate. In version 1 the
// message is the command response; in version 2 it is a SignedResponseEnvelope.
type SignedResponse struct {
	Version   int    `json:"version"`
	Message   []byte `json:"message"`
	Signature []byte `json:"signature"`
}

// SignedResponseEnvelope is the signed message of a version 2 SignedResponse. Every host on a
// network trusts the same CA keys, so the envelope binds the response to one request, host and
// command. Version repeats the outer version because the outer one is not signed.
type SignedResponseEnvelope struct {
	Version int             `json:"version"`
	Nonce   []byte          `json:"nonce"`
	HostID  string          `json:"hostID"`
	Type    string          `json:"type"`
	Value   json.RawMessage `json:"value"`
}

// CheckForUpdateResponseWrapper contains a response to CheckForUpdate inside "data."
type CheckForUpdateResponseWrapper struct {
	Data CheckForUpdateResponse `json:"data"`
}

// CheckForUpdateResponse is the response generated for a CheckForUpdate request.
type CheckForUpdateResponse struct {
	UpdateAvailable bool `json:"updateAvailable"`
}

// DoUpdateRequest is the request sent for a DoUpdate request.
type DoUpdateRequest struct {
	HostPubkeyEd25519  []byte `json:"edPubkeyPEM"`         // Ed25519 (used for signing)
	NebulaPubkeyX25519 []byte `json:"dhPubkeyPEM"`         // X25519 (used for key exchange)
	HostPubkeyP256     []byte `json:"p256HostPubkeyPEM"`   // P256 (used for signing)
	NebulaPubkeyP256   []byte `json:"p256NebulaPubkeyPEM"` // P256 (used for key exchange)
	// Hybrid curve: composite ML-DSA-65 Ed25519 (used for signing), X25519 and ML-KEM-768 (used for key exchange)
	HostPubkeyMLDSA65Ed25519   []byte `json:"mldsa65Ed25519HostPubkeyPEM,omitempty"`
	NebulaPubkeyX25519MLKEM768 []byte `json:"x25519MLKEM768NebulaPubkeyPEM,omitempty"`
	Nonce                      []byte `json:"nonce"`
}

// DoUpdateResponse is the response generated for a DoUpdate request.
type DoUpdateResponse struct {
	Config           []byte                    `json:"config"`
	Counter          uint                      `json:"counter"`
	Nonce            []byte                    `json:"nonce"`
	TrustedKeys      []byte                    `json:"trustedKeys"`
	Organization     HostOrgMetadata           `json:"organization"`
	Network          HostNetworkMetadata       `json:"network"`
	Host             HostHostMetadata          `json:"host"`
	EndpointOIDCMeta *HostEndpointOIDCMetadata `json:"endpointOIDC"`
}

// DoConfigUpdateRequest is the request sent for a DoConfigUpdate request.
type DoConfigUpdateRequest struct {
	HostPubkeyEd25519 []byte `json:"edPubkeyPEM"`       // Ed25519 (used for signing)
	HostPubkeyP256    []byte `json:"p256HostPubkeyPEM"` // P256 (used for signing)
	// Hybrid curve: composite ML-DSA-65 Ed25519 (used for signing)
	HostPubkeyMLDSA65Ed25519 []byte `json:"mldsa65Ed25519HostPubkeyPEM,omitempty"`
	Nonce                    []byte `json:"nonce"`
}

// DoConfigUpdateResponse is the response generated for a DoConfigUpdate request.
type DoConfigUpdateResponse struct {
	Config           []byte                    `json:"config"`
	Counter          uint                      `json:"counter"`
	Nonce            []byte                    `json:"nonce"`
	TrustedKeys      []byte                    `json:"trustedKeys"`
	Organization     HostOrgMetadata           `json:"organization"`
	Network          HostNetworkMetadata       `json:"network"`
	Host             HostHostMetadata          `json:"host"`
	EndpointOIDCMeta *HostEndpointOIDCMetadata `json:"endpointOIDC"`
}

// LongPollWaitResponseWrapper contains a response to LongPollWait inside "data."
type LongPollWaitResponseWrapper struct {
	Data LongPollWaitResponse `json:"data"`
}

// LongPollWaitRequest is the request message associated with a LongPollWait call.
type LongPollWaitRequest struct {
	SupportedActions []string `json:"supportedActions"`
}

// LongPollWaitResponse is the response message associated with a LongPollWait call.
type LongPollWaitResponse struct {
	Action        json.RawMessage `json:"action"` // e.g. NoOp, StreamLogs, DoUpdate
	ResponseToken string          `json:"responseToken"`
}

// CommandResponseResponseWrapper contains a response to CommandResponse inside "data."
type CommandResponseResponseWrapper struct {
	Data CommandResponseResponse `json:"data"`
}

// CommandResponseRequest is the request message associated with a CommandResponse call.
type CommandResponseRequest struct {
	ResponseToken string `json:"responseToken"`
	Response      any    `json:"response"`
}

// CommandResponseResponse is the response message associated with a CommandResponse call.
type CommandResponseResponse struct{}

type ClientInfo struct {
	Identifier   string `json:"identifier"`
	Version      string `json:"version"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

// ReauthenticateRequest is the request sent for a Reauthenticate request.
type ReauthenticateRequest struct {
	// Add fields as needed
}

// UnenrollRequest is the request sent for an Unenroll request.
type UnenrollRequest struct{}

// UnenrollResponse is the signed response message associated with an Unenroll request. It is
// empty because the version 2 envelope already names the deleted host.
type UnenrollResponse struct{}

// ReauthenticateResponse is the response message associated with a Reauthenticate request.
type ReauthenticateResponse struct {
	LoginURL string `json:"loginURL"`
}

// APIResponse is a standard format for the DN API. It does not apply to the DNClient API.
// The API sends exactly one of data or errors.
type APIResponse[T any] struct {
	Data   T                 `json:"data,omitzero"`
	Errors APIResponseErrors `json:"errors,omitempty"`
}

// APIResponseError represents a single error returned in an API error response.
type APIResponseError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Path    string `json:"path"` // may or may not be present
}

// APIResponseErrors is used to parse errors but is not a Golang error itself.
// It may or may not contain actual errors - if it doesn't, it should not be
// converted to an error. This should not be returned from the dnapi package.
type APIResponseErrors []APIResponseError

func (m APIResponseErrors) Err() error {
	if len(m) > 0 {
		return APIErrors(m)
	}
	return nil
}

// APIErrors facilitates converting multiple API errors into a single Golang
// error to be returned to callers.
type APIErrors APIResponseErrors

func (errs APIErrors) Error() string {
	if len(errs) == 0 { // this shouldn't happen
		panic("no errors")
	}

	s := make([]string, len(errs))
	for i := range errs {
		s[i] = errs[i].Message
	}

	return strings.Join(s, ", ")
}

// EnrollEndpoint is the REST enrollment endpoint.
const EnrollEndpoint = "/v2/enroll"

// EnrollRequest is issued to the EnrollEndpoint.
type EnrollRequest struct {
	Code               string `json:"code"`
	NebulaPubkeyX25519 []byte `json:"dhPubkey"`         // X25519 (used for key exchange)
	HostPubkeyEd25519  []byte `json:"edPubkey"`         // Ed25519 (used for signing)
	NebulaPubkeyP256   []byte `json:"nebulaPubkeyP256"` // P256 (used for key exchange)
	HostPubkeyP256     []byte `json:"hostPubkeyP256"`   // P256 (used for signing)
	// Hybrid curve: X25519 and ML-KEM-768 (used for key exchange), composite ML-DSA-65 Ed25519 (used for signing)
	NebulaPubkeyX25519MLKEM768 []byte    `json:"nebulaPubkeyX25519MLKEM768,omitempty"`
	HostPubkeyMLDSA65Ed25519   []byte    `json:"hostPubkeyMLDSA65Ed25519,omitempty"`
	Timestamp                  time.Time `json:"timestamp"`

	// Hostname is the enrolling machine's OS hostname. Optional; informational
	// only, offered to the server as a suggested host name.
	Hostname string `json:"hostname,omitempty"`
}

// EnrollResponseData is included in the EnrollResponse.
type EnrollResponseData struct {
	Config           []byte                    `json:"config"`
	HostID           string                    `json:"hostID"`
	Counter          uint                      `json:"counter"`
	TrustedKeys      []byte                    `json:"trustedKeys"`
	Organization     HostOrgMetadata           `json:"organization"`
	Network          HostNetworkMetadata       `json:"network"`
	Host             HostHostMetadata          `json:"host"`
	EndpointOIDCMeta *HostEndpointOIDCMetadata `json:"endpointOIDC"`
}

// HostOrgMetadata is included in EnrollResponseData.
type HostOrgMetadata struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// HostNetworkMetadata is included in EnrollResponseData.
type HostNetworkMetadata struct {
	ID    string       `json:"id"`
	Name  string       `json:"name"`
	Curve NetworkCurve `json:"curve"`
	CIDR  string       `json:"cidr"`
	CIDRs []string     `json:"cidrs"`
}

// HostHostMetadata is included in EnrollResponseData.
type HostHostMetadata struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	IPAddress   string   `json:"ipAddress"`
	IPAddresses []string `json:"ipAddresses"`
	Ephemeral   bool     `json:"ephemeral"`
}

// HostEndpointOIDCMetadata is included in EnrollResponseData.
type HostEndpointOIDCMetadata struct {
	Email     string     `json:"email"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

// PreAuthEndpoint is called when starting an OIDC auth flow.
const PreAuthEndpoint = "/v1/endpoint-auth/preauth"

type PreAuthData struct {
	PollToken string `json:"pollToken"`
	LoginURL  string `json:"loginURL"`
}

const AuthPollEndpoint = "/v1/endpoint-auth/poll"

type EndpointAuthState string

const (
	EndpointAuthWaiting   EndpointAuthState = "WAITING"
	EndpointAuthStarted   EndpointAuthState = "STARTED"
	EndpointAuthCompleted EndpointAuthState = "COMPLETED"
)

type EndpointAuthPollData struct {
	Status         EndpointAuthState `json:"state"`
	EnrollmentCode string            `json:"enrollmentCode"`
}

// Endpoint SSO login is an OAuth 2.0 authorization server for native apps (RFC 8252). The client
// pushes an authorization request with a PKCE challenge, state and a redirect URI registered for
// it (RFC 9126), opens the authorization endpoint in the system browser, and receives an
// authorization code on that redirect URI, which it redeems at the token endpoint for an endpoint
// OIDC user auth token. There is no poll: a login link forwarded to someone else delivers its
// result to their device, not the sender's.
//
// Only the metadata document's location is fixed. Every other endpoint is read from it, so the
// server can move or split them without a client release.
const OAuthServerMetadataEndpoint = "/.well-known/oauth-authorization-server"

// OAuthServerMetadata is the part of the authorization server metadata (RFC 8414) a client uses.
// The authorization endpoint is a page of the login frontend, on a different host from the API.
type OAuthServerMetadata struct {
	Issuer                             string `json:"issuer"`
	AuthorizationEndpoint              string `json:"authorization_endpoint"`
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint"`
	TokenEndpoint                      string `json:"token_endpoint"`
}

// OAuthClientDNClient is the client ID of the desktop client, whose registered redirect URI is
// http://127.0.0.1:{port}/callback on any port.
const OAuthClientDNClient = "dnclient"

// OAuthClientMobile is the client ID of the mobile app, whose registered redirect URI is
// OAuthMobileCallbackPath on the authorization endpoint's origin, a link the app claims.
const OAuthClientMobile = "mobile"

// OAuthMobileCallbackPath is the path of the mobile app's redirect URI.
const OAuthMobileCallbackPath = "/oauth/callback/android"

// OAuthScopeEndpointHosts lets an endpoint user list, create and renew their own hosts on the
// network they signed in to.
const OAuthScopeEndpointHosts = "endpoint:hosts"

// PushedAuthorizationData is returned by the pushed authorization request endpoint.
type PushedAuthorizationData struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

// OAuthTokenData is returned by the token endpoint. AccessToken is an endpoint OIDC user auth token
// used to authenticate the host-management endpoints below. It is short-lived (ExpiresIn seconds)
// and meant for the burst of calls right after login; there is no refresh token.
//
// Email, NetworkID and NetworkName identify who signed in and which network the login is for. A
// client uses them to decide whether to renew a host it already has enrolled on that network
// (RenewEndpointHost) or to create a new one (CreateEndpointHost), whichever action the user started
// the login from.
type OAuthTokenData struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
	Email       string `json:"email"`
	NetworkID   string `json:"network_id"`
	NetworkName string `json:"network_name"`
}

// OAuthErrorData is an OAuth error response (RFC 6749 section 5.2).
type OAuthErrorData struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// EndpointAuthHostsEndpoint lists the hosts owned by the authenticated endpoint OIDC user, and
// (via POST) creates a new host. Requires an endpoint OIDC user auth token as a Bearer token.
const EndpointAuthHostsEndpoint = "/v2/endpoint-auth/hosts"

// EndpointAuthHost summarizes a host owned by the authenticated endpoint OIDC user.
type EndpointAuthHost struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	NetworkID          string     `json:"networkID"`
	IsBlocked          bool       `json:"isBlocked"`
	NetworkAccessUntil *time.Time `json:"networkAccessUntil"`
	CreatedAt          time.Time  `json:"createdAt"`
}

// EndpointAuthHostsData is returned by a GET to EndpointAuthHostsEndpoint.
type EndpointAuthHostsData struct {
	Hosts []EndpointAuthHost `json:"hosts"`
}

// EndpointAuthEnrollData is returned when creating a host. The client redeems EnrollmentCode via
// EnrollEndpoint to bring the newly-created host online. Do NOT send the endpoint OIDC user auth
// token on the enroll call — EnrollEndpoint rejects requests carrying one.
type EndpointAuthEnrollData struct {
	HostID         string `json:"hostID"`
	EnrollmentCode string `json:"enrollmentCode"`
}

// EndpointAuthRenewData is returned when renewing a host. The host has been granted a fresh
// network-access window and queued for update; it fetches its renewed certificate and config
// through its own (host-key-signed) update flow, so no enrollment code is issued — the server
// never overwrites the host's key. NetworkAccessUntil is nil when the provider imposes no
// session expiry.
type EndpointAuthRenewData struct {
	HostID             string     `json:"hostID"`
	NetworkAccessUntil *time.Time `json:"networkAccessUntil"`
}

const DownloadsEndpoint = "/v1/downloads"

type DownloadsData struct {
	// DNClient maps versions to a map of platforms' download links.
	DNClient map[string]map[string]string `json:"dnclient"`
	// Mobile maps platforms to their download links (i.e. App Store / Play Store.)
	Mobile DownloadsMobile `json:"mobile"`
	// Links to container repositories like Docker
	Container DownloadsContainers `json:"container"`

	// VersionInfo contains information about past versions.
	VersionInfo DownloadsVersionInfo `json:"versionInfo"`
}

type DownloadsVersionInfo struct {
	// DNClient maps versions to their version info.
	DNClient map[string]DNClientVersionInfo `json:"dnclient"`
	// Latest returns the latest versions for each platform.
	Latest DownloadsLatest `json:"latest"`
}

type DownloadsMobile struct {
	Android string `json:"android"`
	IOS     string `json:"ios"`
}

type DownloadsContainers struct {
	Docker string `json:"docker"`
}

type DownloadsLatest struct {
	DNClient string `json:"dnclient"`
	Mobile   string `json:"mobile"`
}

type DNClientVersionInfo struct {
	Latest      bool   `json:"latest"`
	ReleaseDate string `json:"releaseDate"`
}

// NetworkCurve represents the network curve specified by the API.
type NetworkCurve string

const (
	NetworkCurve25519 NetworkCurve = "25519"
	NetworkCurveP256  NetworkCurve = "P256"
	// NetworkCurveEd25519MLKEM768MLDSA65 is Nebula's hybrid post-quantum curve, named as nebula-cert -curve names it.
	NetworkCurveEd25519MLKEM768MLDSA65 NetworkCurve = "Ed25519-MLKEM768-MLDSA65"
)

func (nc *NetworkCurve) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}

	switch s {
	case "25519":
		*nc = NetworkCurve25519
	case "P256":
		*nc = NetworkCurveP256
	case "Ed25519-MLKEM768-MLDSA65":
		*nc = NetworkCurveEd25519MLKEM768MLDSA65
	default:
		return errors.New("invalid network curve")
	}

	return nil
}
