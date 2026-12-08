// Writes tlog.json: Merkle tree roots and proofs, and signed notes, made by
// Go's golang.org/x/mod/sumdb, filippo.io/torchwood and crypto/mldsa, for
// endorse's own tlog code to be checked against. Then checks the other
// way: that tlog-endorse.note, which endorse signed, opens with both test
// keys. Run by `sh make.sh tlog` in the folder above.
package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A test key, made once with note.GenerateKey. It signs nothing real.
const (
	testSigner   = "PRIVATE+KEY+endorse-test-log+fc218395+Acy0XyvSVYYpi+vh9zc4/e0cpHwe4SUr9mnKqKK7sKXy"
	testVerifier = "endorse-test-log+fc218395+AQhciiFegXzFgjJuMQQw80zIbKMZfHU1ua6gUA+t5DgC"
)

// The seed of an ML-DSA-44 test key for the same log. It signs nothing
// real.
const testMLDSASeed = "656e646f7273652d746573742d6d6c2d6473612d34342d736565642d30303031"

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

// The ML-DSA-44 key and a note over the same checkpoint signed by both
// keys: the Ed25519 one by note.Sign, the ML-DSA-44 one by torchwood.
type mldsaNote struct {
	Seed      string `json:"seed"`
	Verifier  string `json:"verifier"`
	PublicKey string `json:"public_key"`
	Note      string `json:"note"`
}

type fixture struct {
	Leaves      string        `json:"leaves"`
	Roots       []root        `json:"roots"`
	Inclusion   []inclusion   `json:"inclusion"`
	Consistency []consistency `json:"consistency"`
	Note        signedNote    `json:"note"`
	MLDSA       mldsaNote     `json:"mldsa"`
}

// Whether note opens with both verifiers, each with a signature of its own,
// and holds text and nothing else.
func openedByBoth(signed []byte, text string, ed, ml note.Verifier) error {
	n, err := note.Open(signed, note.VerifierList(ed, ml))
	if err != nil {
		return err
	}
	if n.Text != text {
		return errors.New("its text isn't the checkpoint's")
	}
	if len(n.UnverifiedSigs) != 0 {
		return errors.New("it has a signature by another key")
	}
	seen := map[uint32]bool{}
	for _, s := range n.Sigs {
		seen[s.Hash] = true
	}
	if len(n.Sigs) != 2 || !seen[ed.KeyHash()] || !seen[ml.KeyHash()] {
		return errors.New("it isn't signed once by each key")
	}
	return nil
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
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run . OUTPUT ENDORSE_NOTE")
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

	// The same checkpoint signed by both keys. torchwood signs with the
	// time and fresh randomness, so a note from an earlier run is kept
	// while it still opens, and the file stays the same from run to run.
	seed, err := hex.DecodeString(testMLDSASeed)
	check(err)
	mlKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	check(err)
	mlVerifier, err := torchwood.NewCosignatureVerifierFromKey("endorse-test-log", mlKey.PublicKey())
	check(err)
	vkey := mlVerifier.String()
	mlLogVerifier, err := torchwood.NewLogVerifier(vkey)
	check(err)
	var previous fixture
	if old, err := os.ReadFile(os.Args[1]); err == nil {
		check(json.Unmarshal(old, &previous))
	} else if !errors.Is(err, os.ErrNotExist) {
		check(err)
	}
	both := []byte(previous.MLDSA.Note)
	if previous.MLDSA.Verifier != vkey || openedByBoth(both, text, verifier, mlLogVerifier) != nil {
		mlSigner, err := torchwood.NewCosignatureSigner("endorse-test-log", mlKey)
		check(err)
		both, err = note.Sign(&note.Note{Text: text}, signer, mlSigner)
		check(err)
		check(openedByBoth(both, text, verifier, mlLogVerifier))
	}
	f.MLDSA = mldsaNote{
		Seed:      base64.StdEncoding.EncodeToString(seed),
		Verifier:  vkey,
		PublicKey: base64.StdEncoding.EncodeToString(mlKey.PublicKey().Bytes()),
		Note:      string(both),
	}

	// What endorse signed with both keys must open here too, by each key.
	ours, err := os.ReadFile(os.Args[2])
	check(err)
	if err := openedByBoth(ours, text, verifier, mlVerifier); err != nil {
		fmt.Fprintf(os.Stderr, "%s doesn't open with both test keys: %v\n", os.Args[2], err)
		os.Exit(1)
	}

	// Without HTML escaping, so "<" and the note's em dash read as they are.
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	check(enc.Encode(f))
	check(os.WriteFile(os.Args[1], out.Bytes(), 0o644))
}
