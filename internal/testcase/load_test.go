package testcase

import (
	"testing"
)

func TestDnsNameToHex(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "with trailing dot",
			input: "local.tokyo-3.jp.",
			want:  "056c6f63616c07746f6b796f2d33026a7000",
		},
		{
			name:  "without trailing dot",
			input: "local.tokyo-3.jp",
			want:  "056c6f63616c07746f6b796f2d33026a7000",
		},
		{
			name:  "root zone with dot",
			input: ".",
			want:  "00",
		},
		{
			name:  "empty string (root zone)",
			input: "",
			want:  "00",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DnsNameToHex(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("DnsNameToHex() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("DnsNameToHex() = %v, want %v", got, tt.want)
			}
		})
	}
}
