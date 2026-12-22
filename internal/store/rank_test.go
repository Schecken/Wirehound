package store

import (
	"fmt"
	"math/big"
	"reflect"
	"testing"
)

func TestRankFallback(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	tx, e := st.db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var quick, slow dimension
	slow.expr = "peer"
	for i := range 514 {
		name := fmt.Sprintf("host%03d", i)
		if i == 513 {
			name = "Unknown"
		}
		slow.add(name, "upload", big.NewInt(100))
		if _, e = tx.Exec("INSERT INTO rollup(dataset,obs,peer,direction,bytes_decimal) VALUES('x',?,?,'upload','100')", name, name); e != nil {
			t.Fatal(e)
		}
		if i < 10 || i == 513 {
			quick.add(name, "upload", big.NewInt(100))
		}
	}
	if !slow.overflow || slow.groups != nil {
		t.Fatal("unbounded ranking")
	}
	a, e := slow.ranking(t.Context(), tx, " WHERE dataset=?", []any{"x"})
	if e != nil {
		t.Fatal(e)
	}
	b, e := quick.ranking(t.Context(), tx, "", nil)
	if e != nil || len(a.Rows) != 12 || len(b.Rows) != 11 || a.Rows[10].Total != "50300" || a.Rows[11].Name != "Unknown" || !reflect.DeepEqual(a.Rows[:10], b.Rows[:10]) {
		t.Fatal(a, b, e)
	}
}
