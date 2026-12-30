package main

import (
	"bytes"
	"io"
	"net/http"
	"net"
	"strings"
	"crypto/ecdsa"
)

var URL = "https://jch.irif.fr:8447"
var NAME = "T1"
var ID = []byte{0, 0, 0, 28}
var SIZE_HEADER = 7
var SIZE_SIGNATURE = 64
var SIZE_KEY = 64
var SIZE_CERTIFICATE = 128
var SIZE_BUF = 1024

func obtain_key() []byte {
	serv, err := http.Get(URL + "/public-key")
	gest_err("obtain_key", err)

	rep, err := io.ReadAll(serv.Body)
	gest_err("obtain_key", err)

	return rep
}

func get_addr_of_peers(peers string) []string {
	// TEST:  on choisit le pair toujours présent pour le moment 
	peer := "jch2"

	addresses_of_peer := obtain_ressources_of_url("/peers/" + peer + "/addresses")

	return addresses_of_peer
}

// --------------FACTORISATION--------------------
func obtain_ressources_of_url(extension string) []string {
	serv, err := http.Get(URL + extension)
	gest_err("obtain_Addresses ", err)

	rep, err := io.ReadAll(serv.Body)
	gest_err("obtain_key", err)
	addr := strings.Split(string(rep), "\n")

	return addr
}

func connect_with_udp(addr string) net.Conn {
	conn, err := net.Dial("udp", addr)
	gest_err("send_Hello_To_serv", err)

	return conn
}

// ATTENTION : ne pas ignorer les autres types de message !!! (switch)
func read_datagramme(conn net.Conn, typeOfRequest int) []byte{
	buf := make([]byte, SIZE_BUF)

	for true {
		n, err := conn.Read(buf)
		gest_err("read", err)

		// vérifier que la taille reçu est cohérente avec le format des datagramme attendues 
		if n < SIZE_HEADER {
			continue // on va pas traiter le paquet 
		}
		
		buf_bis := buf[:n]
		_, typ, _ := decode_header(buf_bis)

		// faire un switch ? 
		// switch typ {
		// 	case 0: // hello 
		// 	case 128: // helloreply
		// 	case 1: // autre 
		// 	default: // pas traité 
		// }
		
		if typ == typeOfRequest {
			buf = buf_bis
			break
		}
	}

	return buf
}

func send_datagramme(conn net.Conn, datagramme []byte) {
	_, err := conn.Write(datagramme)
	gest_err("send_datagramme", err)
}

// vérification de la validité d'un paquet à partir 
func verif_sgn(body []byte, length int, publicKey *ecdsa.PublicKey) bool {
	// on ne signe le paquet de 0 à 7 + length 
	data := body[: SIZE_HEADER+length]
	signature := body[SIZE_HEADER+length: SIZE_HEADER+length+SIZE_SIGNATURE]
	ok := verify_signature(signature, data, publicKey)

	if ok {
		print_fmt_with_color(Green, "Signature vérifié !")
	} else {
		print_fmt_with_color(Red, "Mauvaise signature !")
		// TODO : faire un traitement supplémentaire ? comme arrêter le programme ? 
	}

	return ok
}

/*
	Le serveur renvoie : clé_publique_client:signature(clé_publique_client, clé_privé_serveur)
	On va donc procéder aux deux vérif (la clé_pub_client + la signature)
*/
func verif_certif(publicKey []byte, serverpublicKeyFormatted ecdsa.PublicKey, certificate []byte) bool {

	// vérifier que la clé publique (la notre ou celle du pair avec lequel on communique) à bien été signé avec la clé privé du serveur 
	ok := verify_signature(certificate[64:128], publicKey, &serverpublicKeyFormatted)

	// vérifier aussi que la clé publique est bien contenu dans les 64 premiers octets du certificat !
	cond := ok && bytes.Equal(publicKey, certificate[:64])

	if cond {
		print_fmt_with_color(Green, "Certificat valide !")
	}else {
		print_fmt_with_color(Red, "Mauvais certificat !")
	}

	return cond
}

func decode_id(id []byte) int {
	return (int(id[0]) << 24) + (int(id[1]) << 16) + (int(id[2]) << 8) + int(id[3])
}

func decode_header(header []byte) ([]byte, int, int) {
	id := header[:4]
	typ := int(header[4])
	length := int(header[5]) << 8 + int(header[6]) 
	return id, typ, length
}


// ------------ENVOIE------------
func send_publicKey_to_serv(publicKey []byte, name string) []byte {
	serv, err := http.Post(URL + "/peers/" + name + "/key", "", bytes.NewReader(publicKey))
	gest_err("send_PublicKey_ToServ", err)

	res, err := io.ReadAll(serv.Body)
	gest_err("send_PublicKey_ToServ", err)

	return res
}

func send_hello_to_serv(serv net.Conn, certif []byte, privateKey *ecdsa.PrivateKey) []byte{

	// écrire Hello en big endian 
	msg_signed := create_Hello(ID, certif, privateKey)
	send_datagramme(serv, msg_signed)

	// ATTENTION : le serveur peut envoyer des requpêtes (donc pas forcément la réponse !). Il faut boucler 
	rep := make([]byte, SIZE_BUF)
	for true {
		rep_bis := make([]byte, SIZE_BUF)
		
		// on regarde la réponse du serveur
		n, err := serv.Read(rep_bis)
		gest_err("send_Hello_To_serv", err)
		rep_bis = rep_bis[:n] 
		
		id := decode_id(rep_bis) 
		_ID_ := decode_id(ID)

		typ := int(rep_bis[4])

		// si on reçoit un helloreply ET que l'id correspond (bien destiné à nous) alors c'est bon 
		if typ == 128 && id == _ID_ {
			print_fmt_with_color(Yellow, "%d octets ont été reçus", n)
			rep = rep_bis
			break
		}
	}

	return rep
}

func send_hello_to_client(peer net.Conn, certificate []byte, privateKey *ecdsa.PrivateKey) {
	msg_hello := create_Hello(ID, certificate, privateKey)
	send_datagramme(peer, msg_hello)
}

func send_helloReply_to_serv(id_hello_serv []byte, serv net.Conn, certif []byte, privateKey *ecdsa.PrivateKey) {

	id := decode_id(id_hello_serv)
	print_fmt_with_color(Yellow, "voici l'id de la requêt hello du serveur %d", id)

	// Il faut envoyer l'id de la requête hello DU SERVEUR !
	msg_signed := create_HelloReply(id_hello_serv, certif, privateKey)
	send_datagramme(serv, msg_signed)
}

func send_helloReply_to_peer(id_peer []byte, peer net.Conn, certif []byte, privateKey *ecdsa.PrivateKey) {

	id := decode_id(id_peer)
	print_fmt_with_color(Yellow, "voici l'id de la requêt hello du pair %d ", id)

	msg_signed := create_HelloReply(id_peer, certif, privateKey)
	send_datagramme(peer, msg_signed)
}


// -----------DECODAGE-------------
func decode_hello(serv net.Conn, serverPublicKeyFormatted ecdsa.PublicKey) []byte {	
	hello := read_datagramme(serv, 0)

	print_datagramme(hello)

	id, _, length := decode_header(hello) 

	// la signature couvre tout le paquet excepté la signature du coup
	ok_sgn := verif_sgn(hello, length, &serverPublicKeyFormatted)

	if !ok_sgn {

	}

	return id

}

// laisser la vérification de certificat. Dans le cas du séquentiel ça ne servirait pas car le receive helloreply l'aurait déjà fait 
// mais je préfère laisser pour le programme version parallèle qui pourrait appeler cette fonction bien avant helloreply
func decode_hello_from_peer(peer net.Conn, serverPublicKey []byte) []byte {
	print_fmt_with_color(Yellow, "Nous avons envoyé hello et il à envoyé helloReply... Attendons le hello du pair...")
	body := read_datagramme(peer, 0)

	print_datagramme(body)

	id, _, length := decode_header(body)

	certificate := body[SIZE_HEADER + 4 : SIZE_HEADER + 4 + 128]	
	publicKeyOfPeer := certificate[:SIZE_KEY]
	publicKeyOfPeerFormated := formatted_public_key(publicKeyOfPeer)
	serverPublicKeyFormatted := formatted_public_key(serverPublicKey)

	ok_cert := verif_certif(publicKeyOfPeer, serverPublicKeyFormatted, certificate)
	ok_sgn := verif_sgn(body, length, &publicKeyOfPeerFormated)
	
	if !ok_cert || !ok_sgn {
		return nil
	}

	return id

}

func decode_hello_reply(helloreply []byte, serverPublicKeyFormatted ecdsa.PublicKey) {
	print_datagramme(helloreply)

	_, _, length := decode_header(helloreply)

	// la signature couvre tout le paquet excepté la signature du coup
	ok_sgn := verif_sgn(helloreply, length, &serverPublicKeyFormatted)
	
	if !ok_sgn {

	}

}

func decode_hello_reply_from_peer(peer net.Conn, serverPublicKey []byte) []byte {
	// TODO URGENT : le read_datagramme ne vérifie pas l'id de la réponse alors qu'il est primordiale de le vérifier mais il faudra y penser en même temps 
	// que pour la parallélisation je pense
	body := read_datagramme(peer, 128)

	print_datagramme(body)

	id, _, length := decode_header(body)

	// TEST
	// name := buf_rd[7+4+128 : 7+length]
	// print_fmt_with_color(Yellow, "voici le nom : %s", string(name))
	
	// 4 c'est la taille de l'extension et 128 du certificat contenu dans le body
	certificate := body[SIZE_HEADER + 4 : SIZE_HEADER + 4 + 128]	
	publicKeyOfPeer := certificate[:SIZE_KEY]
	publicKeyOfPeerFormated := formatted_public_key(publicKeyOfPeer)
	serverPublicKeyFormatted := formatted_public_key(serverPublicKey)

	ok_cert := verif_certif(publicKeyOfPeer, serverPublicKeyFormatted, certificate)
	ok_sgn := verif_sgn(body, length, &publicKeyOfPeerFormated)
	
	if !ok_cert || !ok_sgn {
		return nil
	}

	return id

}

func handshake_with_server(serverPublicKey []byte, certificate []byte, publicKey []byte, privateKey *ecdsa.PrivateKey) {
	addr_udp_serv := obtain_ressources_of_url("/addresses")

	serverPublicKeyFormatted := formatted_public_key(serverPublicKey)

	ok_cert := verif_certif(publicKey, serverPublicKeyFormatted, certificate)

	if !ok_cert {

	}
	
	// HELLO & HELLOREPLY
	// 0 = ipv4 | 1 = ipv6
	conn_serv := connect_with_udp(addr_udp_serv[0])
	helloreply := send_hello_to_serv(conn_serv, certificate, privateKey)
	decode_hello_reply(helloreply, serverPublicKeyFormatted)

	// Réception du Hello du serveur et envoie du HelloReply
	id_hello_serv := decode_hello(conn_serv, serverPublicKeyFormatted)
	send_helloReply_to_serv(id_hello_serv, conn_serv, certificate, privateKey)
}	

func handshake_p2p(certificate []byte, privateKey *ecdsa.PrivateKey, serverPublicKey []byte) {
	
	// TODO : faire une table d'association dans le futur ? 
	peers := obtain_ressources_of_url("/peers/")
	// TODO : pour l'instant le pair 0 mais ça va changer
	addresses_of_peer := get_addr_of_peers(peers[0])
	peer := connect_with_udp(addresses_of_peer[0])	
	// 1er sens : nous -> pair
	send_hello_to_client(peer, certificate, privateKey)
	_ = decode_hello_reply_from_peer(peer, serverPublicKey)

	// 2eme sens : client -> nous
	id := decode_hello_from_peer(peer, serverPublicKey)
	send_helloReply_to_peer(id, peer, certificate, privateKey)

}

func main() {	
	id := decode_id(ID)
	print_log_with_color(Blue, "Voici le NOM : %s", NAME)
	print_fmt_with_color(Blue, "Voici l'id : %d", id)

	serverPublicKey := obtain_key()
	privateKey := generate_PrivateKey()
	publicKey := extract_PublicKey(privateKey)
	certificate := send_publicKey_to_serv(publicKey, NAME)

	// handshake avec le serveur
	handshake_with_server(serverPublicKey, certificate, publicKey, privateKey)
	
	// handshake p2p (en cours de dév...)
	handshake_p2p(certificate, privateKey, serverPublicKey)

}