package fonts

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestFontsAreGenuineOFL(t *testing.T) {
	ofl, err := os.ReadFile("OFL.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ofl), "SIL OPEN FONT LICENSE Version 1.1") || !strings.Contains(string(ofl), "The Noto Project Authors") {
		t.Fatal("OFL.txt is not the Noto SIL OFL 1.1 licence")
	}
	for name, f := range map[string]func() []byte{
		"SansRegular": SansRegular, "SansBold": SansBold, "SansItalic": SansItalic, "SansBoldItalic": SansBoldItalic,
		"SerifRegular": SerifRegular, "SerifBold": SerifBold, "SerifItalic": SerifItalic, "SerifBoldItalic": SerifBoldItalic,
		"MonoRegular": MonoRegular,
	} {
		b := f()
		if len(b) < 100_000 || binary.BigEndian.Uint32(b[:4]) != 0x00010000 {
			t.Errorf("%s is not a TrueType font", name)
		}
		b[0] = 0xff
		if f()[0] == 0xff {
			t.Errorf("%s returns a shared buffer", name)
		}
	}
}
