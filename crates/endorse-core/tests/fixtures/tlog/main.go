// Writes tlog.json: Merkle tree roots and proofs, and a signed note, made by
// Go's golang.org/x/mod/sumdb, for endorse's own tlog code to be checked
// against. Run by `sh make.sh tlog` in the folder above.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A test key, made once with note.GenerateKey. It signs nothing real.
const (
	testSigner   = "PRIVATE+KEY+endorse-test-log+fc218395+Acy0XyvSVYYpi+vh9zc4/e0cpHwe4SUr9mnKqKK7sKXy"
	testVerifier = "endorse-test-log+fc218395+AQhciiFegXzFgjJuMQQw80zIbKMZfHU1ua6gUA+t5DgC"
)

// The largest tree, and the sizes above 70 whose roots and proofs are kept.
const leaves = 1000

var larger = []int64{255, 256, 257, 1000}

// Up to this size every inclusion and consistency proof is kept: it takes in
// each power of two up to 32 and the sizes on both sides of it. Larger trees
// get a spread, which keeps the file small.
const every = 33

type root struct {
	Size int64  `json:"size"`
	Root string `json:"root"`
}

type inclusion struct {
	Index int64    `json:"index"`
	Size  int64    `json:"size"`
	Proof []string `json:"proof"`
}

type consistency struct {
	Old   int64    `json:"old"`
	New   int64    `json:"new"`
	Proof []string `json:"proof"`
}

type signedNote struct {
	Signer   string `json:"signer"`
	Verifier string `json:"verifier"`
	Text     string `json:"text"`
	Note     string `json:"note"`
}

type fixture struct {
	Leaves      string        `json:"leaves"`
	Roots       []root        `json:"roots"`
	Inclusion   []inclusion   `json:"inclusion"`
	Consistency []consistency `json:"consistency"`
	Note        signedNote    `json:"note"`
}

func b64(h tlog.Hash) string {
	return base64.StdEncoding.EncodeToString(h[:])
}

func b64s(hs []tlog.Hash) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, b64(h))
	}
	return out
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run . OUTPUT")
		os.Exit(2)
	}
	var stored []tlog.Hash
	reader := tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, 0, len(indexes))
		for _, i := range indexes {
			out = append(out, stored[i])
		}
		return out, nil
	})
	for i := int64(0); i < leaves; i++ {
		hashes, err := tlog.StoredHashes(i, []byte(fmt.Sprintf("leaf %d", i)), reader)
		check(err)
		stored = append(stored, hashes...)
	}

	var sizes []int64
	for n := int64(0); n <= 70; n++ {
		sizes = append(sizes, n)
	}
	sizes = append(sizes, larger...)

	f := fixture{Leaves: "leaf i is the ASCII text \"leaf <i>\", for i from 0"}
	for _, n := range sizes {
		h, err := tlog.TreeHash(n, reader)
		check(err)
		f.Roots = append(f.Roots, root{n, b64(h)})
	}

	addInclusion := func(index, size int64) {
		p, err := tlog.ProveRecord(size, index, reader)
		check(err)
		f.Inclusion = append(f.Inclusion, inclusion{index, size, b64s(p)})
	}
	for size := int64(1); size <= every; size++ {
		for index := int64(0); index < size; index++ {
			addInclusion(index, size)
		}
	}
	for _, size := range larger {
		for _, index := range []int64{0, 1, 2, 63, 64, 127, 128, 129, size / 2, size - 2, size - 1} {
			if index < size {
				addInclusion(index, size)
			}
		}
	}

	addConsistency := func(old, new int64) {
		p, err := tlog.ProveTree(new, old, reader)
		check(err)
		f.Consistency = append(f.Consistency, consistency{old, new, b64s(p)})
	}
	for n := int64(1); n <= every; n++ {
		for old := int64(1); old <= n; old++ {
			addConsistency(old, n)
		}
	}
	spread := []int64{1, 2, 3, 7, 8, 63, 64, 65, 127, 128, 129, 255, 256, 257, 500, 999, 1000}
	for _, n := range larger {
		for _, old := range spread {
			if old <= n {
				addConsistency(old, n)
			}
		}
	}

	// A checkpoint over the first 42 leaves, signed with the test key.
	signer, err := note.NewSigner(testSigner)
	check(err)
	h42, err := tlog.TreeHash(42, reader)
	check(err)
	text := fmt.Sprintf("endorse-test-log\n42\n%s\n", b64(h42))
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	check(err)
	verifier, err := note.NewVerifier(testVerifier)
	check(err)
	_, err = note.Open(signed, note.VerifierList(verifier))
	check(err)
	f.Note = signedNote{testSigner, testVerifier, text, string(signed)}

	// Without HTML escaping, so "<" and the note's em dash read as they are.
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	check(enc.Encode(f))
	check(os.WriteFile(os.Args[1], out.Bytes(), 0o644))
}
