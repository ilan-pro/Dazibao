package main 

import(
	"crypto/ecdsa"
    "fmt"
    "log"
)

type MessageColor int 
const (
	// Pour les erreurs
	Red  	MessageColor = 0
	// Pour les sorties correctes 
	Green 	MessageColor = 1
	// Pour l'affichage classique 
	Blue 	MessageColor = 2
	// Pour le débug
	Yellow 	MessageColor = 3
)

// ------------AFFICHAGES-----------
func print_log_with_color(color_text MessageColor, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)

	switch color_text {
	case Red: 
		log.Printf("\n\033[31m%s\033[0m\n", msg)
	case Green: 
		log.Printf("\n\033[32m%s\033[0m\n", msg)
	case Blue:
		log.Printf("\n\033[34m%s\033[0m\n", msg)
	case Yellow:
		log.Printf("\n\033[33m%s\033[0m\n", msg)
	default:
		log.Printf("\n%s\n", msg)
	} 
}

func print_fmt_with_color(color_text MessageColor, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)

	switch color_text {
	case Red: 
		fmt.Printf("\n\033[31m%s\033[0m\n", msg)
	case Green: 
		fmt.Printf("\n\033[32m%s\033[0m\n", msg)
	case Blue:
		fmt.Printf("\n\033[34m%s\033[0m\n", msg)
	case Yellow:
		fmt.Printf("\n\033[33m%s\033[0m\n", msg)
	default:
		fmt.Printf("\n%s\n", msg)
	} 
}
		
func gest_err(str string, err error) {
	if err != nil {
		log.Fatalf("\033[1;31m%s: %v\033[0m", str, err)
	}
}

// ---------------MESSAGE-------------
func print_datagramme(msg []byte) {
    Id := (int(msg[0]) << 24) + (int(msg[1]) << 16) + (int(msg[2]) << 8) + int(msg[3])
    Length := int(msg[5]) << 8 + int(msg[6])

    fmt.Printf("+------------------------------+\n")
    fmt.Printf("|ID     : %d\n", Id)
    fmt.Printf("|TYPE   : %d\n", int(msg[4]))
    fmt.Printf("|LENGHT : %d\n", Length)
    fmt.Printf("+------------------------------+\n\n")

}

func create_msg(id [4]byte, typ [1]byte, length [2]byte, body []byte, privateKey *ecdsa.PrivateKey) (msg []byte) {
    data := append(id[:], typ[:]...)
    data = append(data, length[:]...)
    data = append(data, body...)
    signature := compute_signature(data, privateKey)
    msg = append(data, signature...)
    return msg
}

func create_Hello(ID []byte, certif []byte, privateKey *ecdsa.PrivateKey) (msg_hello []byte) {
    id := [4]byte{ID[0], ID[1], ID[2], ID[3]}
    typ := [1]byte{0}

    extensions := [4]byte{0}
    certificate := certif
    name := []byte(NAME)

    long := 4 + len(certif) + len(name)
    // TODO : comparer avec l'ancienne façon de faire de Fred car il y avait un truc que je comprenais pas ! et pareillement 
    // dans create_helloReply
    length := [2]byte{byte(long >> 8), byte(long)}

    body := append(extensions[:], certificate...)
    body = append(body, name...)

    return create_msg(id, typ, length, body, privateKey)
}

func create_HelloReply(iden []byte, certif []byte, privateKey *ecdsa.PrivateKey) (msg []byte) {
    id := [4]byte(iden)
    typ := [1]byte{128}

    extensions := [4]byte{0}
    certificate := certif
    name := []byte(NAME)

    long := 4 + len(certif) + len(name)
    length := [2]byte{byte(long >> 8), byte(long)}

    body := append(extensions[:], certificate...)
    body = append(body, name...)

    return create_msg(id, typ, length, body, privateKey)
}