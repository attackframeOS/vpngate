package vpn

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestGetListWithOptions fetches and parses a local fixture served over
// HTTP, exercising the same code path as a real fetch without depending on
// vpngate.net being reachable.
func TestGetListWithOptions(t *testing.T) {
	dat, err := os.ReadFile("../../test_data/vpn_list.csv")
	assert.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(dat)
	}))
	defer server.Close()

	originalVpnList := vpnList
	vpnList = server.URL
	defer func() { vpnList = originalVpnList }()

	servers, err := GetListWithOptions("", "", ListOptions{NoCache: true})
	assert.NoError(t, err)
	assert.Equal(t, 98, len(*servers))
}

// TestParseVpnList parses a local copy of vpn list csv
func TestParseVpnList(t *testing.T) {
	dat, err := os.Open("../../test_data/vpn_list.csv")
	assert.NoError(t, err)

	servers, err := parseVpnList(dat)
	assert.NoError(t, err)

	assert.Equal(t, len(*servers), 98)

	assert.Equal(t, (*servers)[0].CountryLong, "Japan")
	assert.Equal(t, (*servers)[0].CountryShort, "jp")
	assert.Equal(t, (*servers)[0].HostName, "public-vpn-227")
	assert.Equal(t, (*servers)[0].Ping, "13")
	assert.Equal(t, (*servers)[0].Score, 2086924)

	for _, s := range *servers {
		assert.NotEqual(t, "Korea Republic of", s.CountryLong, "CountryLong should be aliased to South Korea")
	}
}

// TestParseVpnListBareQuotes ensures a bare double quote inside an unquoted
// field (as seen in the live vpngate.net Message column) does not break
// parsing of the whole list.
func TestParseVpnListBareQuotes(t *testing.T) {
	header := "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n"
	rows := "a,1.1.1.1,10,5,1,Japan,JP,1,1,1,1,2weeks,op,,Y29uZg==\r\n" +
		"b,2.2.2.2,20,6,1,Japan,JP,1,1,1,1,2weeks,DNC,We recommend connecting using \"vpngate.dnc.ne.jp\",Y29uZg==\r\n" +
		"c,3.3.3.3,30,7,1,Korea Republic of,KR,1,1,1,1,2weeks,op,,Y29uZg==\r\n" +
		"*\r\n"

	servers, err := parseVpnList(strings.NewReader(header + rows))
	assert.NoError(t, err)
	assert.Equal(t, 3, len(*servers))
	assert.Equal(t, "b", (*servers)[1].HostName)
	assert.Equal(t, "2.2.2.2", (*servers)[1].IPAddr)
	assert.Equal(t, "South Korea", (*servers)[2].CountryLong)
}

// TestParseVpnListSkipsMalformedRow ensures a row with the wrong number of
// fields is skipped instead of failing the whole list.
func TestParseVpnListSkipsMalformedRow(t *testing.T) {
	data := "#HostName,IP,Score,Ping,CountryLong,CountryShort,OpenVPN_ConfigData_Base64\r\n" +
		"a,1.1.1.1,10,5,Japan,JP,Y29uZg==\r\n" +
		"broken,row\r\n" +
		"c,3.3.3.3,30,7,Japan,JP,Y29uZg==\r\n"

	servers, err := parseVpnList(strings.NewReader(data))
	assert.NoError(t, err)
	assert.Equal(t, 2, len(*servers))
}
