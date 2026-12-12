package quality

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

// Coverage is a line (or statement) coverage summary.
type Coverage struct {
	Format  string  `json:"format"`
	Covered int     `json:"covered"`
	Total   int     `json:"total"`
	Percent float64 `json:"percent"`
}

// ParseCoverage parses Cobertura XML (coverage.py, JaCoCo via converters, gcovr), LCOV
// (lcov, c8, nyc, cargo-llvm-cov) or a Go cover profile.
func ParseCoverage(raw []byte) (*Coverage, error) {
	t := bytes.TrimSpace(raw)
	switch {
	case bytes.HasPrefix(t, []byte("<?xml")) || bytes.HasPrefix(t, []byte("<coverage")) || bytes.Contains(t[:min(len(t), 400)], []byte("<coverage")):
		var c struct {
			XMLName      xml.Name `xml:"coverage"`
			LinesCovered int      `xml:"lines-covered,attr"`
			LinesValid   int      `xml:"lines-valid,attr"`
			LineRate     float64  `xml:"line-rate,attr"`
		}
		if err := xml.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("not Cobertura XML: %v", err)
		}
		cov := &Coverage{Format: "cobertura", Covered: c.LinesCovered, Total: c.LinesValid}
		if cov.Total == 0 && c.LineRate > 0 {
			return &Coverage{Format: "cobertura", Percent: round2(c.LineRate * 100)}, nil
		}
		return cov.calc()
	case bytes.HasPrefix(t, []byte("mode: ")):
		cov := &Coverage{Format: "go"}
		sc := bufio.NewScanner(bytes.NewReader(t))
		sc.Scan()
		blocks := map[string][2]int{} // block -> stmts, max count
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) != 3 {
				return nil, fmt.Errorf("malformed Go cover profile line %q", sc.Text())
			}
			n, _ := strconv.Atoi(f[1])
			c, _ := strconv.Atoi(f[2])
			b := blocks[f[0]]
			b[0] = n
			if c > b[1] {
				b[1] = c
			}
			blocks[f[0]] = b
		}
		for _, b := range blocks {
			cov.Total += b[0]
			if b[1] > 0 {
				cov.Covered += b[0]
			}
		}
		return cov.calc()
	case bytes.Contains(t, []byte("SF:")) && bytes.Contains(t, []byte("end_of_record")):
		cov := &Coverage{Format: "lcov"}
		sc := bufio.NewScanner(bytes.NewReader(t))
		for sc.Scan() {
			l := sc.Text()
			if v, ok := strings.CutPrefix(l, "LF:"); ok {
				n, _ := strconv.Atoi(v)
				cov.Total += n
			} else if v, ok := strings.CutPrefix(l, "LH:"); ok {
				n, _ := strconv.Atoi(v)
				cov.Covered += n
			}
		}
		return cov.calc()
	}
	return nil, fmt.Errorf("coverage must be Cobertura XML, LCOV or a Go cover profile")
}

func (c *Coverage) calc() (*Coverage, error) {
	if c.Total <= 0 || c.Covered > c.Total {
		return nil, fmt.Errorf("coverage report has no measurable lines")
	}
	c.Percent = round2(float64(c.Covered) * 100 / float64(c.Total))
	return c, nil
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
