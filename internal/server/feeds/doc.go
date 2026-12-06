// Package feeds fetches external data feeds (advisories, KEV, EPSS,
// endoflife.date) on a schedule and imports them into local tables; matching
// never calls the network.
//
// Feed data is untrusted input (ADR 0011): downloads are https only and
// bounded in size before and after decompression, parsers are fuzz-tested,
// and an import becomes current only after it was parsed completely and
// passed the plausibility rules. Until then, and whenever it is rejected,
// the last good data stays. Each feed's freshness is recorded.
package feeds
