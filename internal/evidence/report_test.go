package evidence

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fenil210/security-OS/internal/gateway"
)

func TestHTMLTreatsLedgerLabelsAsData(t *testing.T) {
	value := "<img src=x onerror=alert(1)>"
	var output bytes.Buffer
	err := WriteHTML(&output, gateway.Inspection{
		Summary: gateway.Report{Records: 1},
		Events:  []gateway.EventView{{Sequence: 1, Kind: "deny", Actor: value, Tool: value, DenialReason: gateway.DeniedBinding}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), value) || !strings.Contains(output.String(), "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatal("ledger actor/tool label was not escaped")
	}
}
