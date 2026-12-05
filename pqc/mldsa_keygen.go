package pqc

import (
	"fmt"

	"golang.org/x/crypto/sha3"
)

const (
	mlDSASeedLen   = 32
	mlDSARhoLen    = 32
	mlDSARhoPLen   = 64
	mlDSATrLen     = 64
	mlDSAPolyT1    = 320
	mlDSAPolyT0    = 416
	mlDSAShake128R = 168
	mlDSAShake256R = 136
)

type mlDSAPar struct {
	k, l, eta int
}

func mlDSAParams(alg string) (mlDSAPar, error) {
	switch alg {
	case AlgMLDSA44:
		return mlDSAPar{k: 4, l: 4, eta: 2}, nil
	case AlgMLDSA65:
		return mlDSAPar{k: 6, l: 5, eta: 4}, nil
	case AlgMLDSA87:
		return mlDSAPar{k: 8, l: 7, eta: 2}, nil
	default:
		return mlDSAPar{}, fmt.Errorf("%w: mnemonic keygen supports ML-DSA only", ErrMnemonicAlgorithm)
	}
}

func (p mlDSAPar) etaPacked() int {
	if p.eta == 2 {
		return 96
	}
	return 128
}

func (p mlDSAPar) pkLen() int {
	return mlDSARhoLen + mlDSAPolyT1*p.k
}

func (p mlDSAPar) skLen() int {
	return mlDSASeedLen + mlDSASeedLen + mlDSATrLen + p.etaPacked()*(p.l+p.k) + mlDSAPolyT0*p.k
}

type mlDSAPoly [mlDSAN]int32

func mlDSAKeypairFromSeed(alg string, seed []byte) (pk, sk []byte, err error) {
	if len(seed) != mlDSASeedLen {
		return nil, nil, fmt.Errorf("ml-dsa seed length %d, want %d", len(seed), mlDSASeedLen)
	}
	p, err := mlDSAParams(alg)
	if err != nil {
		return nil, nil, err
	}
	pk, sk = mlDSAKeygenInternal(p, seed)
	return pk, sk, nil
}

// mlDSAKeygenInternal is FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal(ξ).
// It does not call liboqs.
func mlDSAKeygenInternal(p mlDSAPar, seed []byte) (pk, sk []byte) {
	var expanded [128]byte
	h := sha3.NewShake256()
	_, _ = h.Write(seed)
	_, _ = h.Write([]byte{byte(p.k), byte(p.l)})
	_, _ = h.Read(expanded[:])
	defer wipe(expanded[:])

	rho := expanded[:32]
	rhoP := expanded[32:96]
	key := expanded[96:128]

	s1 := make([]mlDSAPoly, p.l)
	s2 := make([]mlDSAPoly, p.k)
	defer func() {
		for i := range s1 {
			wipePoly(&s1[i])
		}
		for i := range s2 {
			wipePoly(&s2[i])
		}
	}()

	for i := 0; i < p.l; i++ {
		uniformEta(&s1[i], rhoP, uint16(i), p.eta)
	}
	for i := 0; i < p.k; i++ {
		uniformEta(&s2[i], rhoP, uint16(p.l+i), p.eta)
	}

	s1hat := make([]mlDSAPoly, p.l)
	copy(s1hat, s1)
	for i := range s1hat {
		ntt(s1hat[i][:])
	}

	t0 := make([]mlDSAPoly, p.k)
	t1 := make([]mlDSAPoly, p.k)
	defer func() {
		for i := range t0 {
			wipePoly(&t0[i])
		}
		for i := range s1hat {
			wipePoly(&s1hat[i])
		}
	}()

	var aRow mlDSAPoly
	var acc mlDSAPoly
	var tmp mlDSAPoly
	for i := 0; i < p.k; i++ {
		acc = mlDSAPoly{}
		for j := 0; j < p.l; j++ {
			uniformPoly(&aRow, rho, uint16(i<<8)+uint16(j))
			for x := 0; x < mlDSAN; x++ {
				tmp[x] = montgomeryReduce(int64(aRow[x]) * int64(s1hat[j][x]))
			}
			for x := 0; x < mlDSAN; x++ {
				acc[x] += tmp[x]
			}
		}
		for x := 0; x < mlDSAN; x++ {
			acc[x] = reduce32(acc[x])
		}
		invNTTToMont(acc[:])
		for x := 0; x < mlDSAN; x++ {
			acc[x] = caddq(acc[x] + s2[i][x])
		}
		for x := 0; x < mlDSAN; x++ {
			t1[i][x] = power2round(&t0[i][x], acc[x])
		}
	}
	wipePoly(&aRow)
	wipePoly(&acc)
	wipePoly(&tmp)

	pk = make([]byte, p.pkLen())
	copy(pk, rho)
	off := mlDSARhoLen
	for i := 0; i < p.k; i++ {
		packT1(pk[off:], &t1[i])
		off += mlDSAPolyT1
	}

	var tr [mlDSATrLen]byte
	th := sha3.NewShake256()
	_, _ = th.Write(pk)
	_, _ = th.Read(tr[:])
	defer wipe(tr[:])

	sk = make([]byte, p.skLen())
	copy(sk[0:32], rho)
	copy(sk[32:64], key)
	copy(sk[64:64+mlDSATrLen], tr[:])
	off = 64 + mlDSATrLen
	etaN := p.etaPacked()
	for i := 0; i < p.l; i++ {
		packEta(sk[off:], &s1[i], p.eta)
		off += etaN
	}
	for i := 0; i < p.k; i++ {
		packEta(sk[off:], &s2[i], p.eta)
		off += etaN
	}
	for i := 0; i < p.k; i++ {
		packT0(sk[off:], &t0[i])
		off += mlDSAPolyT0
	}
	return pk, sk
}

func power2round(a0 *int32, a int32) int32 {
	a1 := (a + (1 << (mlDSAD - 1)) - 1) >> mlDSAD
	*a0 = a - (a1 << mlDSAD)
	return a1
}

func uniformPoly(out *mlDSAPoly, rho []byte, nonce uint16) {
	h := sha3.NewShake128()
	_, _ = h.Write(rho)
	_, _ = h.Write([]byte{byte(nonce), byte(nonce >> 8)})
	buf := make([]byte, mlDSAShake128R)
	ctr := 0
	for ctr < mlDSAN {
		_, _ = h.Read(buf)
		for pos := 0; pos+3 <= len(buf) && ctr < mlDSAN; pos += 3 {
			t := uint32(buf[pos]) | uint32(buf[pos+1])<<8 | uint32(buf[pos+2])<<16
			t &= 0x7FFFFF
			if t < mlDSAQ {
				out[ctr] = int32(t)
				ctr++
			}
		}
	}
}

func uniformEta(out *mlDSAPoly, seed []byte, nonce uint16, eta int) {
	h := sha3.NewShake256()
	_, _ = h.Write(seed)
	_, _ = h.Write([]byte{byte(nonce), byte(nonce >> 8)})
	buf := make([]byte, mlDSAShake256R)
	ctr := 0
	for ctr < mlDSAN {
		_, _ = h.Read(buf)
		ctr += rejEta(out[ctr:], buf, eta)
	}
}

func rejEta(a []int32, buf []byte, eta int) int {
	ctr := 0
	for pos := 0; pos < len(buf) && ctr < len(a); pos++ {
		t0 := uint32(buf[pos]) & 0x0F
		t1 := uint32(buf[pos]) >> 4
		if eta == 2 {
			if t0 < 15 {
				t0 = t0 - (205*t0>>10)*5
				a[ctr] = 2 - int32(t0)
				ctr++
			}
			if t1 < 15 && ctr < len(a) {
				t1 = t1 - (205*t1>>10)*5
				a[ctr] = 2 - int32(t1)
				ctr++
			}
		} else {
			if t0 < 9 {
				a[ctr] = 4 - int32(t0)
				ctr++
			}
			if t1 < 9 && ctr < len(a) {
				a[ctr] = 4 - int32(t1)
				ctr++
			}
		}
	}
	return ctr
}

func packT1(r []byte, a *mlDSAPoly) {
	for i := 0; i < mlDSAN/4; i++ {
		r[5*i+0] = byte(a[4*i+0])
		r[5*i+1] = byte((a[4*i+0] >> 8) | (a[4*i+1] << 2))
		r[5*i+2] = byte((a[4*i+1] >> 6) | (a[4*i+2] << 4))
		r[5*i+3] = byte((a[4*i+2] >> 4) | (a[4*i+3] << 6))
		r[5*i+4] = byte(a[4*i+3] >> 2)
	}
}

func packT0(r []byte, a *mlDSAPoly) {
	for i := 0; i < mlDSAN/8; i++ {
		var t [8]uint32
		for j := 0; j < 8; j++ {
			t[j] = uint32((1 << (mlDSAD - 1)) - a[8*i+j])
		}
		r[13*i+0] = byte(t[0])
		r[13*i+1] = byte(t[0]>>8) | byte(t[1]<<5)
		r[13*i+2] = byte(t[1] >> 3)
		r[13*i+3] = byte(t[1]>>11) | byte(t[2]<<2)
		r[13*i+4] = byte(t[2]>>6) | byte(t[3]<<7)
		r[13*i+5] = byte(t[3] >> 1)
		r[13*i+6] = byte(t[3]>>9) | byte(t[4]<<4)
		r[13*i+7] = byte(t[4] >> 4)
		r[13*i+8] = byte(t[4]>>12) | byte(t[5]<<1)
		r[13*i+9] = byte(t[5]>>7) | byte(t[6]<<6)
		r[13*i+10] = byte(t[6] >> 2)
		r[13*i+11] = byte(t[6]>>10) | byte(t[7]<<3)
		r[13*i+12] = byte(t[7] >> 5)
	}
}

func packEta(r []byte, a *mlDSAPoly, eta int) {
	if eta == 2 {
		for i := 0; i < mlDSAN/8; i++ {
			var t [8]byte
			for j := 0; j < 8; j++ {
				t[j] = byte(eta) - byte(a[8*i+j])
			}
			r[3*i+0] = t[0] | t[1]<<3 | t[2]<<6
			r[3*i+1] = t[2]>>2 | t[3]<<1 | t[4]<<4 | t[5]<<7
			r[3*i+2] = t[5]>>1 | t[6]<<2 | t[7]<<5
		}
		return
	}
	for i := 0; i < mlDSAN/2; i++ {
		t0 := byte(eta) - byte(a[2*i+0])
		t1 := byte(eta) - byte(a[2*i+1])
		r[i] = t0 | t1<<4
	}
}

func wipePoly(p *mlDSAPoly) {
	for i := range p {
		p[i] = 0
	}
}
