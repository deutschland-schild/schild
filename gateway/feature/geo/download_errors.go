package geo

// Why the last download failed, as the dashboard shows it (last_error in the
// overview of the API).
const (
	DownloadErrorTokenMissing  = "token_missing"
	DownloadErrorTokenRejected = "token_rejected"
	DownloadErrorFailed        = "download_failed"
	DownloadErrorTooLarge      = "too_large"
	DownloadErrorInvalidFormat = "invalid_format"
	DownloadErrorSanity        = "sanity_failed"
)
