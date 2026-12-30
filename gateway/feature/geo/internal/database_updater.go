package internal

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/feature/geo"
	"github.com/deutschland-schild/schild/gateway/feature/geo/config"
	"github.com/oschwald/maxminddb-golang/v2"
)

// databaseUpdater downloads the databases of a provider with the token of the operator,
// once an interval. A download that fails changes nothing: the last good database stays
// in use.
//
// The token appears in no log line and no error, and neither in the overview:
// withoutSecrets takes it out of what others report.
type databaseUpdater struct {
	// dependencies
	database        *GeoDatabase
	provider        string
	directory       string
	databaseNames   []string
	tokenFile       string // else the token is in $SCHILD_GEO_TOKEN
	getenv          func(string) string
	refreshInterval time.Duration
	log             *slog.Logger

	// set by tests only
	baseURL  string
	maxBytes int64
	client   *http.Client
}

type downloadedDatabase struct {
	builtAt time.Time
	size    int64
}

// downloadError has a detail for the log, which never contains the token.
type downloadError struct {
	errorCode string // geo.DownloadError...
	detail    string
}

// cappedReader fails when there is more to read than left. An io.LimitReader would end
// as if the file were complete.
type cappedReader struct {
	r    io.Reader
	left int64
}

// The hosts are fixed: a config that could change them could send the token elsewhere.
const (
	ipinfoBaseURL  = "https://ipinfo.io"
	maxmindBaseURL = "https://download.maxmind.com"
)

// maxDownloadBytes limits one download, and one database taken out of an archive. The
// free databases are well below it.
const maxDownloadBytes = 512 << 20

const (
	maxTokenBytes       = 4096
	maxTarEntries       = 64
	retryAfter          = time.Hour
	downloadTimeout     = 15 * time.Minute
	temporaryFileMarker = ".download-"
)

var (
	databaseNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	maxmindTokenPattern = regexp.MustCompile(`^([0-9]{1,20}):([!-~]{1,256})$`)
	ipinfoTokenPattern  = regexp.MustCompile(`^[!-~]{1,512}$`)
	tokenInURLPattern   = regexp.MustCompile(`(?i)(token|license_key|password)=[^&\s"]*`)
)

// sampleAddresses are looked up in every downloaded database before it is used.
var sampleAddresses = []string{"8.8.8.8", "1.1.1.1", "9.9.9.9", "2001:4860:4860::8888", "2606:4700:4700::1111"}

// earliestBuildDate: a database that says it is older has broken metadata.
var earliestBuildDate = time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)

var errCapExceeded = errors.New("too large")

// openConfiguredDatabase opens the database cfg names. The databaseUpdater is nil when
// the provider does not download.
func openConfiguredDatabase(cfg config.GeoConfig, log *slog.Logger) (*GeoDatabase, *databaseUpdater, error) {
	if !cfg.Downloads() {
		database, err := OpenGeoDatabase(cfg.DatabaseFile)
		return database, nil, err
	}
	directory := downloadDirectory(cfg)
	database, err := openDownloadedDatabases(cfg.Provider, directory, cfg.Databases, cfg.DatabaseFile)
	return database, &databaseUpdater{
		database:        database,
		provider:        cfg.Provider,
		directory:       directory,
		databaseNames:   cfg.Databases,
		tokenFile:       cfg.TokenFile,
		getenv:          os.Getenv,
		refreshInterval: time.Duration(cfg.AutoUpdateInterval),
		log:             log,
	}, err
}

// downloadDirectory is a directory for each provider next to geo.database_file, by default
// /var/lib/schild/geo/<provider>.
func downloadDirectory(cfg config.GeoConfig) string {
	return filepath.Join(filepath.Dir(cfg.DatabaseFile), cfg.Provider)
}

func newDownloadError(errorCode, detail string) *downloadError {
	return &downloadError{errorCode: errorCode, detail: detail}
}

// run downloads at once when a database is missing or too old, then once an interval,
// and after a failure within the hour.
func (u *databaseUpdater) run(ctx context.Context) {
	u.removeTemporaryFiles()
	now := time.Now()
	timer := time.NewTimer(max(u.untilFirstDownload(now), u.untilRetry(now)))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		wait := u.refreshInterval
		if errorCode := u.updateDatabases(ctx); errorCode != "" {
			wait = min(wait, retryAfter)
		}
		timer.Reset(wait)
	}
}

func (u *databaseUpdater) untilFirstDownload(now time.Time) time.Duration {
	var oldest time.Time
	for _, name := range u.databaseNames {
		st, err := os.Stat(filepath.Join(u.directory, name+".mmdb"))
		if err != nil {
			return 0
		}
		if oldest.IsZero() || st.ModTime().Before(oldest) {
			oldest = st.ModTime()
		}
	}
	if len(u.databaseNames) == 0 {
		return u.refreshInterval
	}
	return max(oldest.Add(u.refreshInterval).Sub(now), 0)
}

// untilRetry is how long a failure before a reload still holds back the next download:
// a reload asks the provider no sooner than run would have, unless the token file
// changed since.
func (u *databaseUpdater) untilRetry(now time.Time) time.Duration {
	failure := u.database.lastFailure.Load()
	if failure == nil {
		return 0
	}
	if info, err := os.Stat(u.tokenFile); err == nil && info.ModTime().After(failure.at) {
		return 0
	}
	return failure.at.Add(min(u.refreshInterval, retryAfter)).Sub(now)
}

// updateDatabases downloads every database once. It returns "" or the error code of the
// first failure; the databases that arrived are in use in both cases.
func (u *databaseUpdater) updateDatabases(ctx context.Context) string {
	errorCode := u.downloadDatabases(ctx)
	switch {
	case errorCode == "":
		u.database.lastFailure.Store(nil)
	case ctx.Err() != nil:
		// A reload or the end of the gateway stopped it, not the provider.
	default:
		u.database.lastFailure.Store(&failedDownload{errorCode: errorCode, at: time.Now().UTC()})
	}
	return errorCode
}

func (u *databaseUpdater) downloadDatabases(ctx context.Context) string {
	token, failure := u.readToken()
	if failure != nil {
		u.log.Warn("geo download skipped, the last good database stays in use", "provider", u.provider, "error", failure.errorCode, "detail", failure.detail)
		return failure.errorCode
	}
	secrets := []string{token}
	if i := strings.IndexByte(token, ':'); i > 0 {
		secrets = append(secrets, token[i+1:])
	}
	// Everyone may read the files: they are public reference data, without a visitor or
	// the token in them. By default the directory lies below data_dir (0700) anyway.
	if err := os.MkdirAll(u.directory, 0o755); err != nil { //nolint:gosec // see above
		u.log.Warn("geo download failed, the last good database stays in use", "provider", u.provider, "error", geo.DownloadErrorFailed, "detail", withoutSecrets(err, secrets...))
		return geo.DownloadErrorFailed
	}
	firstErrorCode := ""
	replaced := false
	for _, name := range u.databaseNames {
		downloaded, failure := u.downloadDatabase(ctx, name, token)
		if failure != nil {
			failure.detail = withoutSecrets(errors.New(failure.detail), secrets...)
			u.log.Warn("geo download failed, the last good database stays in use", "provider", u.provider, "database", name, "error", failure.errorCode, "detail", failure.detail)
			if firstErrorCode == "" {
				firstErrorCode = failure.errorCode
			}
			continue
		}
		replaced = true
		u.log.Info("geo database updated", "provider", u.provider, "database", name, "built_at", downloaded.builtAt.Format(time.RFC3339), "bytes", downloaded.size)
	}
	if replaced {
		u.removeUnconfiguredDatabases()
		if err := u.database.reload(); err != nil {
			u.log.Warn("geo reload after download", "provider", u.provider, "detail", withoutSecrets(err, secrets...))
		}
	}
	return firstErrorCode
}

// downloadDatabase checks the file before it takes the place of <name>.mmdb. A file that
// fails does not stay behind.
func (u *databaseUpdater) downloadDatabase(ctx context.Context, name, token string) (downloadedDatabase, *downloadError) {
	if !databaseNamePattern.MatchString(name) {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, "invalid database id")
	}
	req, err := u.newDownloadRequest(ctx, name, token)
	if err != nil {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	resp, err := u.httpClient().Do(req)
	if err != nil {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorTokenRejected, fmt.Sprintf("HTTP %d", resp.StatusCode))
	case resp.StatusCode != http.StatusOK:
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, fmt.Sprintf("HTTP %d", resp.StatusCode))
	}
	limit := u.downloadLimit()
	if resp.ContentLength > limit {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorTooLarge, fmt.Sprintf("%d bytes > %d", resp.ContentLength, limit))
	}
	temporary, err := os.CreateTemp(u.directory, "."+name+temporaryFileMarker+"*")
	if err != nil {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	temporaryPath := temporary.Name()
	keep := false
	defer func() {
		if !keep {
			temporary.Close()
			os.Remove(temporaryPath)
		}
	}()
	body := &cappedReader{r: resp.Body, left: limit}
	var size int64
	if u.provider == cgeo.MaxMind {
		size, err = extractDatabase(temporary, body, name, limit)
	} else {
		size, err = io.Copy(temporary, body)
	}
	if err != nil {
		var archiveError *downloadError
		switch {
		case errors.Is(err, errCapExceeded):
			return downloadedDatabase{}, newDownloadError(geo.DownloadErrorTooLarge, fmt.Sprintf("more than %d bytes", limit))
		case errors.As(err, &archiveError):
			return downloadedDatabase{}, archiveError
		case ctx.Err() != nil:
			return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, "cancelled")
		}
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	if err := temporary.Sync(); err != nil {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	if err := temporary.Close(); err != nil {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	builtAt, failure := checkDatabase(u.provider, name, temporaryPath, time.Now())
	if failure != nil {
		return downloadedDatabase{}, failure
	}
	if err := os.Chmod(temporaryPath, 0o644); err != nil { //nolint:gosec // public reference data, see downloadDatabases
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	if err := os.Rename(temporaryPath, filepath.Join(u.directory, name+".mmdb")); err != nil {
		return downloadedDatabase{}, newDownloadError(geo.DownloadErrorFailed, withoutSecrets(err, token))
	}
	keep = true
	return downloadedDatabase{builtAt: builtAt, size: size}, nil
}

// readToken takes the first line of the token file, else $SCHILD_GEO_TOKEN:
//
//	ipinfo:  the access token
//	maxmind: "<account id>:<licence key>"
func (u *databaseUpdater) readToken() (string, *downloadError) {
	var raw string
	if u.tokenFile != "" {
		f, err := os.Open(u.tokenFile)
		if err != nil {
			return "", newDownloadError(geo.DownloadErrorTokenMissing, "token_file not readable")
		}
		b, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
		f.Close()
		if err != nil || len(b) > maxTokenBytes {
			return "", newDownloadError(geo.DownloadErrorTokenMissing, "token_file not readable or too long")
		}
		raw = string(b)
	} else if u.getenv != nil {
		raw = u.getenv(config.TokenEnv)
	}
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		raw = raw[:i]
	}
	token := strings.TrimSpace(raw)
	if token == "" {
		return "", newDownloadError(geo.DownloadErrorTokenMissing, "no token in token_file or "+config.TokenEnv)
	}
	switch u.provider {
	case cgeo.MaxMind:
		if !maxmindTokenPattern.MatchString(token) {
			return "", newDownloadError(geo.DownloadErrorTokenMissing, `maxmind token is not "<account id>:<licence key>"`)
		}
	case cgeo.IPInfo:
		if !ipinfoTokenPattern.MatchString(token) {
			return "", newDownloadError(geo.DownloadErrorTokenMissing, "ipinfo token has unexpected characters")
		}
	}
	return token, nil
}

// newDownloadRequest: IPinfo takes the token only in the URL
// (https://ipinfo.io/data/<db>.mmdb?token=...), MaxMind as HTTP basic auth
// (https://download.maxmind.com/geoip/databases/<db>/download?suffix=tar.gz).
func (u *databaseUpdater) newDownloadRequest(ctx context.Context, name, token string) (*http.Request, error) {
	var downloadURL string
	switch u.provider {
	case cgeo.IPInfo:
		base := u.baseURL
		if base == "" {
			base = ipinfoBaseURL
		}
		downloadURL = base + "/data/" + url.PathEscape(name) + ".mmdb?token=" + url.QueryEscape(token)
	case cgeo.MaxMind:
		base := u.baseURL
		if base == "" {
			base = maxmindBaseURL
		}
		downloadURL = base + "/geoip/databases/" + url.PathEscape(name) + "/download?suffix=tar.gz"
	default:
		return nil, fmt.Errorf("provider %q does not download", u.provider)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, errors.New("invalid download request")
	}
	if u.provider == cgeo.MaxMind {
		accountID, licenceKey, _ := strings.Cut(token, ":")
		req.SetBasicAuth(accountID, licenceKey)
	}
	req.Header.Set("User-Agent", "schild-geo")
	return req, nil
}

func (u *databaseUpdater) httpClient() *http.Client {
	if u.client != nil {
		return u.client
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{Transport: t, Timeout: downloadTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("redirect to a non-https URL")
		}
		// net/http drops the Authorization header on a redirect to another
		// host (MaxMind redirects to its storage host with a signed URL).
		return nil
	}}
}

func (u *databaseUpdater) downloadLimit() int64 {
	if u.maxBytes > 0 {
		return u.maxBytes
	}
	return maxDownloadBytes
}

// removeTemporaryFiles: a crash during a download leaves one behind.
func (u *databaseUpdater) removeTemporaryFiles() {
	ents, err := os.ReadDir(u.directory)
	if err != nil {
		return
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), temporaryFileMarker) {
			_ = os.Remove(filepath.Join(u.directory, e.Name()))
		}
	}
}

func (u *databaseUpdater) removeUnconfiguredDatabases() {
	keep := map[string]bool{}
	for _, n := range u.databaseNames {
		keep[n+".mmdb"] = true
	}
	ents, err := os.ReadDir(u.directory)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".mmdb") && !keep[e.Name()] {
			_ = os.Remove(filepath.Join(u.directory, e.Name()))
		}
	}
}

// checkDatabase refuses a file that is no MMDB, has implausible metadata or knows none of
// the sampleAddresses. It returns when the database was built.
func checkDatabase(provider, name, file string, now time.Time) (time.Time, *downloadError) {
	r, err := maxminddb.Open(file)
	if err != nil {
		return time.Time{}, newDownloadError(geo.DownloadErrorInvalidFormat, "not an MMDB file")
	}
	defer r.Close()
	if err := r.Verify(); err != nil {
		return time.Time{}, newDownloadError(geo.DownloadErrorInvalidFormat, "MMDB verification failed")
	}
	md := r.Metadata
	built := time.Unix(int64(md.BuildEpoch), 0).UTC()
	switch {
	case md.BinaryFormatMajorVersion != 2 || md.IPVersion != 4 && md.IPVersion != 6 || md.NodeCount == 0:
		return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "unexpected MMDB metadata")
	case built.Before(earliestBuildDate) || built.After(now.Add(48*time.Hour)):
		return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "implausible build date")
	case md.DatabaseType == "":
		return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "no database type")
	case provider == cgeo.MaxMind && !strings.EqualFold(md.DatabaseType, name):
		return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "database type "+quotedDatabaseType(md.DatabaseType)+" is not "+name)
	}
	found := false
	for _, s := range sampleAddresses {
		ip, perr := netip.ParseAddr(s)
		if perr != nil || !ip.Is4() && md.IPVersion == 4 {
			continue
		}
		var m map[string]any
		res := r.Lookup(ip)
		if err := res.Decode(&m); err != nil {
			return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "sample lookup "+s+" failed")
		}
		if !res.Found() {
			continue
		}
		rec, err := cgeo.Map(provider, m)
		if err != nil {
			return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "sample record "+s+" does not map")
		}
		if rec.Country != cgeo.UnknownCountry || rec.ASN != nil {
			found = true
		}
	}
	if !found && carriesLocation(provider, md.DatabaseType) {
		return time.Time{}, newDownloadError(geo.DownloadErrorSanity, "no sample address found")
	}
	return built, nil
}

// carriesLocation reports whether the database knows every public address. One that only
// marks some, such as GeoIP2-Anonymous-IP, need not know the sampleAddresses.
func carriesLocation(provider, dbType string) bool {
	if provider != cgeo.MaxMind {
		return true
	}
	t := strings.ToLower(dbType)
	for _, k := range []string{"country", "city", "asn", "isp", "enterprise"} {
		if strings.Contains(t, k) {
			return true
		}
	}
	return false
}

func quotedDatabaseType(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return fmt.Sprintf("%q", s)
}

// extractDatabase copies <name>.mmdb out of the archive of MaxMind. No path in the archive
// decides where something is written.
func extractDatabase(dst io.Writer, src io.Reader, name string, limit int64) (int64, error) {
	zr, err := gzip.NewReader(src)
	if err != nil {
		if errors.Is(err, errCapExceeded) {
			return 0, err
		}
		return 0, newDownloadError(geo.DownloadErrorInvalidFormat, "not a gzip archive")
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for i := 0; i < maxTarEntries; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, errCapExceeded) {
				return 0, err
			}
			return 0, newDownloadError(geo.DownloadErrorInvalidFormat, "broken tar archive")
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != name+".mmdb" {
			continue
		}
		if h.Size > limit {
			return 0, errCapExceeded
		}
		n, err := io.Copy(dst, &cappedReader{r: tr, left: limit})
		if err != nil {
			if errors.Is(err, errCapExceeded) {
				return n, err
			}
			return n, newDownloadError(geo.DownloadErrorInvalidFormat, "broken tar archive")
		}
		return n, nil
	}
	return 0, newDownloadError(geo.DownloadErrorInvalidFormat, "archive has no "+name+".mmdb")
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, errCapExceeded
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, errCapExceeded
	}
	return n, err
}

func (e *downloadError) Error() string { return e.errorCode + ": " + e.detail }

// withoutSecrets is the message of err without URLs and without the secrets. An error of
// net/http carries the URL, which for IPinfo holds the token.
func withoutSecrets(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	for _, s := range secrets {
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
			msg = strings.ReplaceAll(msg, url.QueryEscape(s), "[redacted]")
		}
	}
	msg = tokenInURLPattern.ReplaceAllString(msg, "$1=[redacted]")
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}
