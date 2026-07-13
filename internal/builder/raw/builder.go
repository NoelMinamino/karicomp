package raw

type Builder struct {
	rawBytes []byte
}

func NewBuilder(b []byte) *Builder {
	return &Builder{rawBytes: b}
}

func (b *Builder) Build() ([]byte, bool, string, error) {
	return b.rawBytes, false, "", nil
}
