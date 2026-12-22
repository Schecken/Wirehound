package learn

import "testing"

func TestTemporalValidation(t *testing.T) {
	s := []Sample{}
	for i := int64(0); i < 40; i++ {
		s = append(s, Sample{i * 10, 1, "Video"}, Sample{i * 10, 2, "Music"}, Sample{i * 10, 2, "Music"})
		c := "Gaming"
		if i >= 30 {
			c = "Storage"
		}
		s = append(s, Sample{i * 10, 3, c})
	}
	m := Fit(s)
	if !m.Valid() || m.Lookup(1) != "Streaming" || m.Lookup(2) != "Music" || m.Lookup(3) != "" || m.Lookup(4) != "" || m.Examples != 117 || m.Validation != 30 {
		t.Fatal(m)
	}
	if Fit(s[:30]) != nil || Fit(make([]Sample, Limit+1)) != nil {
		t.Fatal("unsupported samples")
	}
	for i := range s {
		s[i].Category = "Music"
	}
	if Fit(s) != nil {
		t.Fatal("one class")
	}
}
func TestShape(t *testing.T) {
	for _, f := range []struct {
		proto, dir string
		port       int
		b, p       string
		want       int
	}{
		{"TCP", "download", 443, "1500000", "1000", 25}, {"UDP", "upload", 8443, "500", "5", 76}, {"TCP", "upload", 443, "60000", "1000", 0}, {"TCP", "upload", 22, "9000", "10", 0}, {"TCP", "internal", 443, "500", "5", 0}, {"TCP", "download", 443, "9999", "0", 0}, {"TCP", "download", 443, "-1", "10", 0},
	} {
		if got := Shape(f.proto, f.dir, f.port, f.b, f.p); got != f.want {
			t.Fatal(got, f)
		}
	}
}

func BenchmarkTrainingLimit(b *testing.B) {
	samples := make([]Sample, Limit)
	for i := range samples {
		samples[i] = Sample{Second: int64(i) * 10, Shape: 1 + i%200, Category: []string{"Music", "Streaming"}[i%2]}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if Fit(samples) == nil {
			b.Fatal("fit")
		}
	}
}
func BenchmarkEstimate(b *testing.B) {
	m := &Model{}
	for i := 1; i <= 200; i++ {
		m.Leaves = append(m.Leaves, Leaf{Shape: i, Category: "Music"})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if m.Lookup(Shape("TCP", "download", 443, "1500000", "1000")) != "Music" {
			b.Fatal("estimate")
		}
	}
}

func TestUnseenTrafficHoldout(t *testing.T) {
	var samples []Sample
	for i := int64(0); i < 50; i++ {
		for j, c := range []string{"Streaming", "Gaming", "Music", "Browsing"} {
			samples = append(samples, Sample{Second: i*100 + int64(j)*10, Shape: 1 + j, Category: c})
		}
	}
	m := Fit(samples)
	if m == nil {
		t.Fatal("no model")
	}
	before, after := 0, 0
	var empty *Model
	for i := 0; i < 40; i++ {
		want := []string{"Streaming", "Gaming", "Music", "Browsing"}[i%4]
		if empty.Lookup(1+i%4) == want {
			before++
		}
		if m.Lookup(1+i%4) == want {
			after++
		}
	}
	if before != 0 || after != 40 || m.Lookup(105) != "" {
		t.Fatal(before, after)
	}
	t.Logf("controlled repeated shapes: %d to %d correct of 40", before, after)
}
