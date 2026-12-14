package credentials

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	maxTokenFormBytes         = 8 * 1024
	maxCredentialRequestBytes = 64 * 1024
	maxEnrollmentProofText    = 16 * 1024
	enrollmentCredentialType  = "cose_sign_admission_vc"
)

// EnrollmentRoutes exposes the two wallet requests. The caller configures
// HTTPS and server deadlines, creates witnessed offers separately, and supplies
// fresh request material. The material sources must support concurrent calls.
func EnrollmentRoutes(issuer *EnrollmentIssuer,
	tokenMaterial func() (token, nonce [32]byte, err error),
	credentialMaterial func() (EnrollmentIssuance, error),
) http.Handler {
	routes := http.NewServeMux()
	routes.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		body, status := enrollmentBody(w, r, "application/x-www-form-urlencoded", maxTokenFormBytes)
		if status != http.StatusOK {
			enrollmentHTTPError(w, status, "invalid_request")
			return
		}
		form, err := url.ParseQuery(string(body))
		clear(body)
		grant, code := form.Get("grant_type"), form.Get("pre-authorized_code")
		pin, hasPIN := form["tx_code"]
		expectedFields := 2
		if hasPIN {
			expectedFields++
		}
		if err != nil || len(form["grant_type"]) != 1 || len(form["pre-authorized_code"]) != 1 ||
			len(form) != expectedFields || hasPIN && len(pin) != 1 ||
			len(grant) > maxEnrollmentPIN || len(code) > maxEnrollmentNonce ||
			hasPIN && len(pin[0]) > maxEnrollmentPIN {
			enrollmentHTTPError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		if grant != enrollmentGrant {
			enrollmentHTTPError(w, http.StatusBadRequest, "unsupported_grant_type")
			return
		}
		var txCode *string
		if hasPIN {
			txCode = &pin[0]
		}
		token, nonce, err := tokenMaterial()
		defer clear(token[:])
		defer clear(nonce[:])
		if err != nil {
			enrollmentHTTPError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		result, err := issuer.Exchange(grant, code, txCode, token, nonce)
		switch {
		case err == nil:
			enrollmentJSON(w, http.StatusOK, result)
		case errors.Is(err, ErrEnrollmentOffer), errors.Is(err, ErrEnrollmentPIN), errors.Is(err, ErrEnrollmentRevoked):
			enrollmentHTTPError(w, http.StatusBadRequest, "invalid_grant")
		default:
			enrollmentHTTPError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		}
	})
	routes.HandleFunc("POST /credential", func(w http.ResponseWriter, r *http.Request) {
		token, ok := enrollmentBearer(r.Header.Values("Authorization"))
		if !ok {
			enrollmentHTTPError(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		body, status := enrollmentBody(w, r, "application/json", maxCredentialRequestBytes)
		if status != http.StatusOK {
			enrollmentHTTPError(w, status, "invalid_request")
			return
		}
		defer clear(body)
		req, err := decodeEnrollmentRequest(body)
		if err != nil {
			enrollmentHTTPError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		if req.Configuration != enrollmentConfig {
			enrollmentHTTPError(w, http.StatusBadRequest, "unsupported_credential_format")
			return
		}
		if req.ProofType != enrollmentProofType {
			enrollmentHTTPError(w, http.StatusBadRequest, "invalid_proof")
			return
		}
		material, err := credentialMaterial()
		if err != nil {
			enrollmentHTTPError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		wire, err := issuer.Redeem(token, req, material)
		switch {
		case err == nil:
			enrollmentJSON(w, http.StatusOK, struct {
				Format     string `json:"format"`
				Credential string `json:"credential"`
			}{enrollmentCredentialType, base64.RawURLEncoding.EncodeToString(wire)})
		case errors.Is(err, ErrEnrollmentToken):
			enrollmentHTTPError(w, http.StatusUnauthorized, "invalid_token")
		case errors.Is(err, ErrEnrollmentRevoked):
			enrollmentHTTPError(w, http.StatusBadRequest, "invalid_grant")
		case errors.Is(err, ErrEnrollmentClock), errors.Is(err, ErrEnrollmentStatus):
			enrollmentHTTPError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		case errors.Is(err, ErrThumbprint), errors.Is(err, errEnrollmentProof):
			enrollmentHTTPError(w, http.StatusBadRequest, "invalid_proof")
		default:
			enrollmentHTTPError(w, http.StatusInternalServerError, "server_error")
		}
	})
	return routes
}

func enrollmentBody(w http.ResponseWriter, r *http.Request, mediaType string, limit int64) ([]byte, int) {
	actual, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || actual != mediaType {
		return nil, http.StatusUnsupportedMediaType
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, http.StatusRequestEntityTooLarge
	case err != nil:
		return nil, http.StatusBadRequest
	default:
		return body, http.StatusOK
	}
}

func enrollmentBearer(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	token = strings.TrimLeft(token, " ")
	return token, found && strings.EqualFold(scheme, "Bearer") && opaqueEnrollmentText(token, maxEnrollmentNonce)
}

func opaqueEnrollmentText(value string, limit int) bool {
	return len(value) != 0 && len(value) <= limit && strings.IndexFunc(value, func(c rune) bool {
		return !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_')
	}) < 0
}

func enrollmentHTTPError(w http.ResponseWriter, status int, code string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	enrollmentJSON(w, status, struct {
		Error string `json:"error"`
	}{code})
}

func enrollmentJSON(w http.ResponseWriter, status int, result any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	body, err := json.Marshal(result)
	if err != nil {
		status = http.StatusInternalServerError
		body = []byte(`{"error":"server_error"}`)
	}
	w.WriteHeader(status)
	// A disconnected client will have to obtain another offer after redemption.
	_, _ = w.Write(body)
}

// enrollmentObject checks the exact names at each fixed-depth object. Reading
// keys separately prevents the standard decoder from silently merging duplicates.
func enrollmentObject(wire []byte, names ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(wire))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, ErrClaim
	}
	fields := make(map[string]json.RawMessage, len(names))
	for decoder.More() {
		key, err := decoder.Token()
		name, isName := key.(string)
		if err != nil || !isName || !slices.Contains(names, name) || fields[name] != nil {
			return nil, ErrClaim
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, ErrClaim
		}
		fields[name] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || len(fields) != len(names) {
		return nil, ErrClaim
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrClaim
	}
	return fields, nil
}

func decodeEnrollmentRequest(body []byte) (EnrollmentRequest, error) {
	fields, err := enrollmentObject(body, "credential_configuration_id", "proof", "subject_keys")
	if err != nil {
		return EnrollmentRequest{}, err
	}
	proof, err := enrollmentObject(fields["proof"], "proof_type", "cose_sign1")
	if err != nil {
		return EnrollmentRequest{}, err
	}
	keys, err := enrollmentObject(fields["subject_keys"], "ed25519", "mldsa", "x25519", "mlkem")
	if err != nil {
		return EnrollmentRequest{}, err
	}
	var req EnrollmentRequest
	if json.Unmarshal(fields["credential_configuration_id"], &req.Configuration) != nil ||
		json.Unmarshal(proof["proof_type"], &req.ProofType) != nil ||
		len(req.Configuration) == 0 || len(req.Configuration) > maxEnrollmentPIN ||
		len(req.ProofType) == 0 || len(req.ProofType) > maxEnrollmentPIN {
		return EnrollmentRequest{}, ErrClaim
	}
	b64 := base64.RawURLEncoding.Strict()
	for name, dest := range map[string][]byte{
		"ed25519": req.Keys.Ed25519[:], "mldsa": req.Keys.MLDSA[:],
		"x25519": req.Keys.X25519[:], "mlkem": req.Keys.MLKEM[:],
	} {
		var value string
		if json.Unmarshal(keys[name], &value) != nil || len(value) != b64.EncodedLen(len(dest)) {
			return EnrollmentRequest{}, ErrClaim
		}
		if n, err := b64.Decode(dest, []byte(value)); err != nil || n != len(dest) {
			return EnrollmentRequest{}, ErrClaim
		}
	}
	var encoded string
	if json.Unmarshal(proof["cose_sign1"], &encoded) != nil || !opaqueEnrollmentText(encoded, maxEnrollmentProofText) {
		return EnrollmentRequest{}, ErrClaim
	}
	req.Proof, err = b64.DecodeString(encoded)
	return req, err
}
