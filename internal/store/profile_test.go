package store

import (
	"database/sql"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestProfileWindow(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	tx, err := st.reader.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	end := time.Unix(100, 500000000)
	table := `(SELECT 40000000000 AS end_ns,'Unknown' AS category,'Unknown' AS service,'video.googlevideo.com' AS domain,443 AS port,'download' AS direction,'18446744073709551615' AS bytes_decimal,'2' AS packets_decimal,'fixture' AS source
 UNION ALL SELECT 40500000000,'Streaming','','',443,'download','5','1','fixture'
 UNION ALL SELECT 99000000000,'Unknown','HTTPS','',443,'upload','8','1','fixture'
 UNION ALL SELECT 100000000000,'Music','','',443,'download','9','1','fixture')`
	read := func(src string) *model.TrafficProfile {
		p, e := profile(t.Context(), tx, "(SELECT *, 'TCP' AS proto, '' AS fingerprint FROM "+src+")", " WHERE 1", nil, model.LocalQuery{ProfileEnd: end})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := read(table)
	if p.Protocols["HTTPS ?"].Upload[59] != "8" || p.Records != 3 || len(p.Tracks) != 2 || p.Seconds != 60 || p.Tracks["Streaming"].Download[0] != "18446744073709551620" || p.Tracks["Streaming"].Packets != "3" || p.Tracks["Other web ports"].Upload[59] != "8" {
		t.Fatal(p)
	}
	if read("(SELECT 41000000000 end_ns,'Video' category,'' service,'' domain,443 port,'download' direction,'9' bytes_decimal,'1' packets_decimal,'summary' source)") != nil {
		t.Fatal("manufactured seconds from summary")
	}
}
