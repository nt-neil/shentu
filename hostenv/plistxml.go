package hostenv

// encodePlistXML writes the values ParsePlist reads as an XML property list: the
// recorder keeps a masked binary plist this way. An XML plist's date holds
// whole seconds (as Apple writes it): a binary date's fraction of a second
// is lost, so a replay may read a time up to a second earlier than the
// host did. A null object (bplist 0x00, read as nil) is left out.

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

func encodePlistXML(v any) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(xml.Header + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n<plist version=\"1.0\">\n")
	if err := plistXMLValue(&b, v); err != nil {
		return nil, err
	}
	b.WriteString("\n</plist>\n")
	return b.Bytes(), nil
}

func plistXMLText(b *bytes.Buffer, tag, s string) {
	b.WriteString("<" + tag + ">")
	xml.EscapeText(b, []byte(s))
	b.WriteString("</" + tag + ">")
}

func plistXMLValue(b *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case string:
		plistXMLText(b, "string", t)
	case int64:
		plistXMLText(b, "integer", strconv.FormatInt(t, 10))
	case uint64:
		plistXMLText(b, "integer", strconv.FormatUint(t, 10))
	case float64:
		if math.IsInf(t, 0) || math.IsNaN(t) {
			return fmt.Errorf("plist real %v", t)
		}
		plistXMLText(b, "real", strconv.FormatFloat(t, 'g', -1, 64))
	case bool:
		if t {
			b.WriteString("<true/>")
		} else {
			b.WriteString("<false/>")
		}
	case []byte:
		plistXMLText(b, "data", base64.StdEncoding.EncodeToString(t))
	case time.Time:
		plistXMLText(b, "date", t.UTC().Format("2006-01-02T15:04:05Z"))
	case []any:
		b.WriteString("<array>")
		for _, x := range t {
			if x == nil {
				continue
			}
			if err := plistXMLValue(b, x); err != nil {
				return err
			}
		}
		b.WriteString("</array>")
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("<dict>")
		for _, k := range keys {
			if t[k] == nil {
				continue
			}
			plistXMLText(b, "key", k)
			if err := plistXMLValue(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteString("</dict>")
	default:
		return fmt.Errorf("plist value %T", v)
	}
	return nil
}
