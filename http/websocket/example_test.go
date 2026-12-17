package websocket_test

import (
	csrng "crypto/rand"
	"crypto/sha1"
	"io"
	"log"
	"net"
	"time"

	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/http/websocket"
)

// ExampleConn_OpenClient_echo has a client send a message to an echo server and wait for it to come back.
func ExampleConn_OpenClient_echo() {
	const (
		host    = "localhost:8080"
		message = "Hello!"
	)
	tcpConn, err := net.DialTimeout("tcp", host, time.Second)
	if err != nil {
		log.Fatal("while dialing:", err)
	}
	defer tcpConn.Close()
	tcpConn.SetDeadline(time.Now().Add(5 * time.Second))

	var client websocket.Conn
	err = client.Configure(make([]byte, 1024), make([]byte, 1024), websocket.Config{Entropy: csrng.Read})
	if err != nil {
		log.Fatal(err)
	}
	var hdr httpraw.HeaderV1
	hdr.Reset(make([]byte, 0, 1024), 16) // Memory for the request and then the response.
	hdr.SetRequestTarget("/echo")
	hdr.Set("Host", host)
	err = client.OpenClient(tcpConn, &hdr, sha1.New())
	if err != nil {
		log.Fatal("protocol switch:", err, hdr.String())
	}
	defer client.Close()
	log.Printf("protocol switch success. prepare msg=%q", message)

	err = client.WriteMessage(websocket.FrameText, []byte(message))
	if err != nil {
		log.Fatal("while writing:", err)
	}
	var buf [1024]byte
	n, _, err := client.ReadMessage(buf[:])
	if err != nil {
		log.Fatal("while reading:", err)
	}
	log.Println("got message:", string(buf[:n]))

	// Say goodbye and wait for the server to do so, dropping any message still on its way.
	client.CloseWrite(websocket.StatusGoingAway, "bye bye")
	for err == nil {
		_, err = client.NextMessage()
	}
	if err != io.EOF {
		log.Fatal("server did not close:", err)
	}
}
