package cli

import (
	"encoding/json"
	"io"
)

func encodeJSON(w io.Writer, value any) error { return json.NewEncoder(w).Encode(value) }
