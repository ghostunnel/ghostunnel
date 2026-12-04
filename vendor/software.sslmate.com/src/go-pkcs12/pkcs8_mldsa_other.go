// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !go1.27

package pkcs12

func parseMLDSAPrivateKey(der []byte) (key interface{}, ok bool, err error) {
	return nil, false, nil
}
