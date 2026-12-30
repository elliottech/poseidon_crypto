package signature

import (
	"encoding/binary"
	"math/big"
	"testing"

	curve "github.com/elliottech/poseidon_crypto/curve/ecgfp5"
	g "github.com/elliottech/poseidon_crypto/field/goldilocks"
	gFp5 "github.com/elliottech/poseidon_crypto/field/goldilocks_quintic_extension"
	p2 "github.com/elliottech/poseidon_crypto/hash/poseidon2_goldilocks_plonky2"
)

func TestSchnorrSignAndVerify(t *testing.T) {
	sk := curve.SampleScalar() // Sample a secret key
	msg := make([]g.GoldilocksField, 244)
	for i := 0; i < 244; i++ {
		msg[i] = g.SampleF()
	}
	hashedMsg := p2.HashToQuinticExtension(msg)

	sig := SchnorrSignHashedMessage(hashedMsg, sk)
	pk := SchnorrPkFromSk(sk)
	if !IsSchnorrSignatureValid(pk, hashedMsg, sig) {
		t.Fatalf("Signature is invalid")
	}
}

func FuzzTestSchnorrSignAndVerify(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4}, []byte{5, 6, 7, 8})

	f.Fuzz(func(t *testing.T, a, b []byte) {
		scalar := curve.FromNonCanonicalBigInt(new(big.Int).SetBytes(a))
		if scalar.Equals(curve.ZERO) {
			return
		}

		msgBytes := make([]g.GoldilocksField, 0)
		for i := 0; i < len(b); i += 8 {
			var chunk [8]byte
			copy(chunk[:], b[i:min(i+8, len(b))])
			msgBytes = append(msgBytes, g.GoldilocksField(binary.LittleEndian.Uint64(chunk[:])))
		}
		hashedMsg := p2.HashToQuinticExtension(msgBytes)

		sig := SchnorrSignHashedMessage(hashedMsg, scalar)
		pk := SchnorrPkFromSk(scalar)
		if !IsSchnorrSignatureValid(pk, hashedMsg, sig) {
			t.Fatalf("Signature is invalid")
		}
	})
}

func TestComparativeSchnorrSignAndVerify(t *testing.T) {
	sks := []curve.ECgFp5Scalar{
		curve.ECgFp5Scalar{
			12235002942052073545,
			1175977464658719998,
			8536934969147463310,
			6524687619313720391,
			2922072024880609112,
		},
		curve.ECgFp5Scalar{
			14609471659974493146,
			15558617123161593410,
			853367204868339037,
			17594253198278631904,
			368396584122947478,
		},
		curve.ECgFp5Scalar{
			846395111423676945, 1354180063821346280, 5751371120309175011, 4898038106472090654, 1076345918732914302,
		},
	}
	hashedMessages := []gFp5.Element{
		gFp5.Element{
			g.GoldilocksField(8398652514106806347),
			g.GoldilocksField(11069112711939986896),
			g.GoldilocksField(9732488227085561369),
			g.GoldilocksField(18076754337204438535),
			g.GoldilocksField(17155407358725346236),
		},
		gFp5.Element{
			g.GoldilocksField(14569490467507212064),
			g.GoldilocksField(2707063505563578676),
			g.GoldilocksField(7506743487465742335),
			g.GoldilocksField(12569771346154554175),
			g.GoldilocksField(4305083698940175790),
		},
		gFp5.Element{
			g.GoldilocksField(17529153479246803593),
			g.GoldilocksField(1743712677205511695),
			g.GoldilocksField(4834285972617397460),
			g.GoldilocksField(5486672566342530358),
			g.GoldilocksField(7254989001695704129),
		},
	}
	ks := []curve.ECgFp5Scalar{
		curve.ECgFp5Scalar{
			5245666847777449560,
			15178169970799106939,
			4403065012435293749,
			15306540389399388999,
			8935555081913173844,
		},
		curve.ECgFp5Scalar{
			1980123857560067020,
			10696795398834097509,
			3211831869376171671,
			6194822139276031840,
			3482023782412490864,
		},
		curve.ECgFp5Scalar{
			10299597990997564957, 8547298489021408803, 12250978550108858722, 5282281975236198197, 5328603554431393061,
		},
	}
	expectedSs := [][5]uint64{
		[5]uint64{
			6950590877883398434,
			17178336263794770543,
			11012823478139181320,
			16445091359523510936,
			5882925226143600273,
		},
		[5]uint64{
			15189311883262425203,
			16924634885527914505,
			11098200095411565797,
			11441434601417451505,
			2245797172600273048,
		},
		[5]uint64{
			1747989245728027396, 18083435619737379521, 18276259610811995786, 15101757397705334408, 5007814817019340642,
		},
	}
	expectedEs := [][5]uint64{
		[5]uint64{
			4544744459434870309,
			4180764085957612004,
			3024669018778978615,
			15433417688859446606,
			6775027260348937828,
		},
		[5]uint64{
			4905460437060282008,
			9275377852059362729,
			10383772785796962929,
			6858067464918579610,
			7078247668913970626,
		},
		[5]uint64{
			4911725746357568132, 12205663641120664338, 16433506899074513700, 14763562571101437023, 2547950465160283358,
		},
	}

	for i := 0; i < len(sks); i++ {
		sig := SchnorrSignHashedMessage2(hashedMessages[i], sks[i], ks[i])
		for j := 0; j < 5; j++ {
			if sig.S[j] != expectedSs[i][j] {
				t.Fatalf("sig.S[%d]: Expected %d, but got %d", j, expectedSs[i][j], sig.S[j])
			}
			if sig.E[j] != expectedEs[i][j] {
				t.Fatalf("sig.E[%d]: Expected %d, but got %d", j, expectedEs[i][j], sig.E[j])
			}
		}

		pk := SchnorrPkFromSk(sks[i])
		if !IsSchnorrSignatureValid(pk, hashedMessages[i], sig) {
			t.Fatalf("Signature is invalid")
		}
	}
}

func TestBytes(t *testing.T) {
	sk := curve.SampleScalar() // Sample a secret key
	msg := make([]g.GoldilocksField, 244)
	for i := 0; i < 244; i++ {
		msg[i] = g.SampleF()
	}
	hashedMsg := p2.HashToQuinticExtension(msg) // Random message

	sig := SchnorrSignHashedMessage(hashedMsg, sk)
	sig2, err := SigFromBytes(sig.ToBytes())
	if err != nil {
		t.Fatalf("Failed to convert signature bytes to Schnorr signature: %v", err)
	}
	if !sig2.S.Equals(sig.S) || !sig2.E.Equals(sig.E) {
		t.Fatalf("bytes do not match")
	}

	pk, err := gFp5.FromCanonicalLittleEndianBytes(SchnorrPkFromSk(sk).ToLittleEndianBytes())
	if err != nil {
		t.Fatalf("failed to convert public key bytes to field element: %v", err)
	}

	if err := Validate(pk.ToLittleEndianBytes(), hashedMsg.ToLittleEndianBytes(), sig2.ToBytes()); err != nil {
		t.Fatalf("Signature is invalid")
	}

	// Works with non-canonical inputs
	sig3 := sig2
	sig3.S = sig3.S.AddInner(curve.N)
	sig3.E = sig3.E.AddInner(curve.N)
	if err := Validate(pk.ToLittleEndianBytes(), hashedMsg.ToLittleEndianBytes(), sig3.ToBytes()); err != nil {
		t.Fatalf("Signature is invalid")
	}
}

func TestRejectNeutralPublicKey(t *testing.T) {
	msg := make([]g.GoldilocksField, 244)
	for i := 0; i < 244; i++ {
		msg[i] = g.SampleF()
	}
	hashedMsg := p2.HashToQuinticExtension(msg)

	// Forge (s, e) with r = s*G, which satisfies r = s*G + e*O when pk is the neutral point.
	s := curve.SampleScalar()
	r := SchnorrPkFromSk(s)
	preImage := make([]g.GoldilocksField, 10)
	copy(preImage[:5], r[:])
	copy(preImage[5:], hashedMsg[:])
	e := curve.FromGfp5(p2.HashToQuinticExtension(preImage))
	forgedSig := Signature{S: s, E: e}

	if IsSchnorrSignatureValid(gFp5.FP5_ZERO, hashedMsg, forgedSig) {
		t.Fatalf("expected neutral public key to be rejected")
	}

	if err := Validate(gFp5.FP5_ZERO.ToLittleEndianBytes(), hashedMsg.ToLittleEndianBytes(), forgedSig.ToBytes()); err == nil {
		t.Fatalf("expected Validate to reject canonical all-zero public key")
	}

	// Non-canonical zero: limb 0 equals Goldilocks prime ORDER (0 mod p), remaining limbs 0.
	nonCanonicalZero := make([]byte, gFp5.Bytes)
	binary.LittleEndian.PutUint64(nonCanonicalZero[0:8], g.ORDER)
	if err := Validate(nonCanonicalZero, hashedMsg.ToLittleEndianBytes(), forgedSig.ToBytes()); err == nil {
		t.Fatalf("expected Validate to reject non-canonical zero public key")
	}
}

func BenchmarkSignatureVerify(b *testing.B) {
	sk := curve.SampleScalar() // Sample a secret key
	msg := make([]g.GoldilocksField, 244)
	for i := 0; i < 244; i++ {
		msg[i] = g.SampleF()
	}
	hashedMsg := p2.HashToQuinticExtension(msg)
	hashedMsgBytes := hashedMsg.ToLittleEndianBytes()
	k := curve.SampleScalar()

	sig := SchnorrSignHashedMessage2(hashedMsg, sk, k).ToBytes()
	pk := SchnorrPkFromSk(sk).ToLittleEndianBytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := Validate(pk, hashedMsgBytes, sig)
		if err != nil {
			b.Fatalf("Signature is invalid")
		}
	}
}

func BenchmarkSignatureSign(b *testing.B) {
	sk := curve.SampleScalar() // Sample a secret key
	msg := make([]g.GoldilocksField, 244)
	for i := 0; i < 244; i++ {
		msg[i] = g.SampleF()
	}
	hashedMsg := p2.HashToQuinticExtension(msg)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SchnorrSignHashedMessage(hashedMsg, sk)
	}
}
