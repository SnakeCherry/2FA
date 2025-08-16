package main

import (
	"fmt"
	"time"
	"math"
	"crypto/sha1"
	"crypto/hmac"
	"encoding/base64"
	"encoding/base32"
	"encoding/binary"
	"bytes"
)

func getS(secret string, byteLen int) {
	var lenS int = len(secret)
	var appendNo int = byteLen - lenS
	var byteArray = [byteLen]byte{}
	for i:= 0; i<lenS; i++ {
		byteArray[i] = secret[i]
	}
	return byteArray
}

func xorPads(byteArray byte, byteLen int) {
	var ipadArray = [byteLen]byte{}
	for i:=0; i<byteLen; i++ {
		ipadArray[i] = byteArray[i] ^ 0x36
		//XOR each byte in byteArray with 0x36
	}
	return ipadArray
}


func timeCounter(timeStep int, startTime int) {
	var timeDiff int = time.Now().Unix() - startTime
	var counterStep int = math.floor(timeDiff / timeStep)
	return counterStep
}


func counterAppend(counterStep int, ipadArray byte) {
	var counterByte = make([]byte, 4)
	binary.BigEndian.PutUint32(counterByte, 31415926)
	lenArray = len(ipadArray) + 4
	var newArray = [lenArray]byte{}
	for i:=0; i<len(ipadArray); i++ {
		newArray[i] = ipadArray[i]
	}
	for i:=len(ipadArray); i<lenArray; i++ {
		newArray[i] = counterByte[i-len(ipadArray)]
	}
	return newArray
}

func shaHash(byteArray byte) {
	var sha = sha1.New()
	sha.Write(byteArray)
	var hashedKey = sha.Sum(nil)
	return hashedKey
}







































