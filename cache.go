package main

import (
	"strconv"

	"github.com/miekg/dns"
)

// Negative, empty, truncated and error responses are deliberately not cached.
// Successful answers use the shortest TTL across all ordinary resource records;
// OPT's TTL field contains EDNS flags and must not influence cache lifetime.
func dnsCacheControl(response *dns.Msg) string {
	if response == nil || response.Rcode != dns.RcodeSuccess || response.Truncated || len(response.Answer) == 0 {
		return "no-store"
	}
	var minimum uint32 = 2147483647
	for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := rr.Header().Ttl
			if rr.Header().Rrtype == dns.TypeTSIG || ttl == 0 || ttl > 2147483647 {
				return "no-store"
			}
			if ttl < minimum {
				minimum = ttl
			}
		}
	}
	return "max-age=" + strconv.FormatUint(uint64(minimum), 10)
}
