package httphi_test

import (
	csrng "crypto/rand"
	"crypto/sha1"
	"fmt"
	"io"
	"log"
	"net"
	"os"

	"github.com/soypat/lneto/http/httphi"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/http/websocket"
)

// ExampleRouter_linux goes over how to setup a linux server using raw linux connections.
// See [ExampleMuxSlice_query_forms_multipart] on how to define handlers for common HTTP processing.
func ExampleRouter() {
	const numWorkers = 8
	const memoryPerConn = 2048
	var mux httphi.MuxSlice
	mux.Handle("GET /", func(ex *httphi.Exchange) {
		ex.WriteBody([]byte("hello world"))
	})
	var router httphi.Router
	cfg := httphi.DefaultRouterConfig(numWorkers, memoryPerConn, mux.MaxPathValues())
	err := router.Configure(&mux, cfg)
	if err != nil {
		log.Fatal(err)
	}
	const port = ":8080"
	listener, err := net.Listen("tcp", port)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("server up at http://localhost%s", port)
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		err = router.Handle(conn)
		if err != nil {
			log.Println("httphi.Router failed to handle connection:", err)
		}
	}
}

// ExampleMuxSlice_query_forms_multipart goes over how to define Handlers (HandleFunc).
// See [ExampleRouter_linux] for how to setup the server.
func ExampleMuxSlice_query_forms_multipart() {

	var mux httphi.MuxSlice

	mux.Handle("/users/{id}", func(ex *httphi.Exchange) {
		userID := ex.PathValue("id")
		fmt.Printf("someone requested data for user %s\n", userID)
	})

	mux.Handle("/query", func(ex *httphi.Exchange) {
		// query parameter in URL.
		const decodeQuery = true
		const queryKey = "search"
		valueRaw, present := ex.RequestQueryValue(queryKey)
		if !present {
			return
		}
		valueDecoded, present := ex.RequestQueryAppend(nil, queryKey, decodeQuery)
		fmt.Printf("got query=%v %s=%s (raw:%s)\n", present, queryKey, valueDecoded, valueRaw)
	})

	mux.Handle("GET /form", func(ex *httphi.Exchange) {
		// Request Body Form. The form owns the memory: hand it a buffer and
		// forbid growth to bound what a request may spend.
		var form httpraw.Form
		form.Reset(make([]byte, 0, 1024), 8) // Room for 8 pairs.
		form.EnableBufferGrowth(false)
		err := ex.RequestParseForm(&form, false, false)
		if err != nil {
			ex.WriteHeader(httphi.StatusInternalServerError)
			return
		}
		for i := range form.Len() {
			k, v := form.Pair(i)
			fmt.Printf("received form value %d: %s=%s\n", i, k, v)
		}
	})

	mux.Handle("GET /file-upload", func(ex *httphi.Exchange) {
		// File upload directly onto server using multipart.
		formbuf := make([]byte, 1024)
		var parts [8]httphi.MultipartSink // A body with more parts is refused.
		_, err := ex.ReadMultiparts(parts[:], formbuf, func(hdr *httpraw.MultipartHeader) io.WriteCloser {
			fp, err := os.Create(string(hdr.Filename))
			if err != nil {
				return nil
			}
			return fp // Will write full file contents to fp.
		})
		if err != nil {
			ex.WriteHeader(httphi.StatusInternalServerError)
			return
		}
	})

}

// ExampleExchange_AcceptWebsocket serves websocket connections along with other HTTP requests.
// See [ExampleRouter] for how to setup the server.
func ExampleExchange_AcceptWebsocket() {
	var mux httphi.MuxSlice
	mux.Handle("GET /", func(exch *httphi.Exchange) {
		exch.RespondString(200, "text/plain", "websocket is at /echo")
	})
	mux.Handle("GET /echo", func(exch *httphi.Exchange) {
		// Take these from a pool of fixed size to bound the connections open at the same time.
		conn := new(websocket.Conn)
		err := conn.Configure(make([]byte, 256), make([]byte, 256), websocket.Config{})
		if err != nil {
			log.Fatal(err)
		}
		err = exch.AcceptWebsocket(conn, sha1.New(), httphi.WebsocketConfig{})
		if err != nil {
			log.Println("refused websocket:", err)
			return
		}
		go echo(conn) // Router can go on to serve others.
	})
	var router httphi.Router
	err := router.Configure(&mux, httphi.DefaultRouterConfig(2, 2048, mux.MaxPathValues()))
	if err != nil {
		log.Fatal(err)
	}
	defer router.Shutdown()

	// A connection accepted by a listener goes here instead.
	serverSide, clientSide := net.Pipe()
	err = router.Handle(serverSide)
	if err != nil {
		log.Fatal(err)
	}

	var client websocket.Conn
	client.Configure(make([]byte, 256), make([]byte, 256), websocket.Config{Entropy: csrng.Read})
	var hdr httpraw.HeaderV1
	hdr.SetRequestTarget("/echo")
	hdr.Set("Host", "localhost")
	err = client.OpenClient(clientSide, &hdr, sha1.New())
	if err != nil {
		log.Fatal(err)
	}
	var buf [64]byte
	for _, message := range []string{"hello", "world"} {
		client.WriteMessage(websocket.FrameText, []byte(message))
		n, frameType, err := client.ReadMessage(buf[:])
		fmt.Println(frameType, string(buf[:n]), err)
	}
	client.CloseWrite(websocket.StatusNormalClosure, "bye")
	_, err = client.NextMessage()
	fmt.Println(err)
	// Output:
	// text hello <nil>
	// text world <nil>
	// EOF
}

func echo(conn *websocket.Conn) {
	defer conn.Close()
	var buf [64]byte
	for {
		n, frameType, err := conn.ReadMessage(buf[:])
		if err == io.EOF {
			return // Client said goodbye and was answered.
		} else if err != nil {
			log.Println("while reading:", err)
			return
		}
		err = conn.WriteMessage(frameType, buf[:n])
		if err != nil {
			log.Println("while writing:", err)
			return
		}
	}
}
