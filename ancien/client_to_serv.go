// package main

// import (
// 	"bytes"
// 	"fmt"
// 	"io"
// 	"log"
// 	"math/big"
// 	"net/http"
// 	"net"
// 	"strings"

// 	"crypto/ecdsa"
// )

// var URL = "https://jch.irif.fr:8447"

// var NAME = "T4"
// var ID = []byte{0, 0, 0, 28}

// var SIZE_SIGNATURE = 64

// func gest_err(str string, err error) {
// 	if err != nil {
// 		log.Fatal(str, err)
// 	}
// }


// // -------------SERV FUNC---------------
// func obtain_key() []byte {
// 	serv, err := http.Get(URL + "/public-key")
// 	gest_err("obtain_key", err)

// 	rep, err := io.ReadAll(serv.Body)

// 	var B big.Int

// 	(&B).SetBytes(rep)

// 	return rep
// }

// func obtain_Addresses_of_url(extension string) []string {
// 	serv, err := http.Get(URL + extension)
// 	gest_err("obtain_Addresses ", err)

// 	rep, err := io.ReadAll(serv.Body)

// 	addr := strings.Split(string(rep), "\n")

// 	return addr
// }

// func obtain_Peers() []string {
// 	serv, err := http.Get(URL + "/peers/")
// 	gest_err("obtain_Peers", err)

// 	rep, err := io.ReadAll(serv.Body)

// 	peers := strings.Split(string(rep), "\n")

// 	return peers
// }

// func send_PublicKey_ToServ(publicKey []byte, name string) []byte {
// 	serv, err := http.Post(URL + "/peers/" + name + "/key", "", bytes.NewReader(publicKey))
// 	gest_err("send_PublicKey_ToServ", err)

// 	res, err := io.ReadAll(serv.Body)
// 	gest_err("send_PublicKey_ToServ", err)

// 	return res
// }

// func connect_udp_to_serv(addr []string) net.Conn {
// 	// addr[0]=ipv4 : addr[1]=ipv6
// 	serv, err := net.Dial("udp", addr[0])
// 	gest_err("send_Hello_To_serv", err)

// 	return serv
// }

// func send_Hello_To_serv(serv net.Conn, certif []byte, privateKey *ecdsa.PrivateKey) []byte{

// 	// écrire Hello en big endian 
// 	msg_signed := create_Hello(ID, certif, privateKey)
// 	n, err := serv.Write(msg_signed)
// 	gest_err("send_Hello_To_serv", err)
// 	fmt.Printf("\n%d octets ont été écrits, attendons la réponse...\n", n)

// 	// ATTENTION : le serveur peut envoyer des requpêtes (donc pas forcément la réponse !). Il faut boucler 
// 	rep := make([]byte, 1024)
// 	for true {
// 		rep_bis := make([]byte, 1024)
// 		// on regarde la réponse du serveur
// 		n, err = serv.Read(rep_bis)
// 		gest_err("send_Hello_To_serv", err)
// 		rep_bis = rep_bis[:n] 
// 		id := (int(rep_bis[0]) << 24) + (int(rep_bis[1]) << 16) + (int(rep_bis[2]) << 8) + int(rep_bis[3])
// 		_ID_ := (int(ID[0]) << 24) + (int(ID[1]) << 16) + (int(ID[2]) << 8) + int(ID[3])
// 		typ := int(rep_bis[4])

// 		// si on reçoit un helloreply ET que l'id correspond (bien destiné à nous) alros c'est bon 
// 		if typ == 128 && id == _ID_ {
// 			fmt.Printf("\n%d octets ont été reçus\n", n)
// 			rep = rep_bis
// 			break
// 		}
// 	}

// 	return rep
// }

// func decode_hello_reply(helloreply []byte, serverPublicKeyFormatted ecdsa.PublicKey) {
// 	print_datagramme(helloreply)

// 	length := int(helloreply[5]) << 8 + int(helloreply[6])

// 	// la signature couvre tout le paquet excepté la signature du coup
// 	body_reply := helloreply[: 7+length]
// 	signature := helloreply[7+length: 7+length+SIZE_SIGNATURE]
// 	ok := verify_signature(signature, body_reply, &serverPublicKeyFormatted)

// 	if ok {
// 		fmt.Printf("Le serveur à bien répondu au Hello avec HelloReply !\n\n")
// 	} else {
// 		fmt.Printf("Le serveur n'a pas bien répondu au Hello...\n\n")
// 	}

// }

// func decode_hello(serv net.Conn, serverPublicKeyFormatted ecdsa.PublicKey) []byte {	
// 	hello := make([]byte, 1024)

// 	for true {
// 		hello_bis := make([]byte, 1024)
// 		n, err := serv.Read(hello_bis)
// 		gest_err("helloReply", err)
		
// 		hello_bis = hello_bis[:n]
// 		typ := int(hello_bis[4])

// 		// si on reçoit un hello alors c'est bon 
// 		if typ == 0 {
// 			hello = hello_bis
// 			break
// 		}
// 	}

// 	print_datagramme(hello)

// 	length := int(hello[5]) << 8 + int(hello[6])
// 	id := hello[:4]

// 	// la signature couvre tout le paquet excepté la signature du coup
// 	body_reply := hello[: 7+length]
// 	signature := hello[7+length: 7+length+SIZE_SIGNATURE]
// 	ok := verify_signature(signature, body_reply, &serverPublicKeyFormatted)

// 	if ok {
// 		fmt.Printf("Le serveur à bien envoyé Hello !\n\n")
// 	} else {
// 		fmt.Printf("Le serveur n'a pas bien envoyé Hello...\n\n")
// 	}

// 	return id

// }

// func send_helloReply_to_serv(ID_hello_serv []byte, serv net.Conn, certif []byte, privateKey *ecdsa.PrivateKey) {

// 	id := (int(ID_hello_serv[0]) << 24) + (int(ID_hello_serv[1]) << 16) + (int(ID_hello_serv[2]) << 8) + int(ID_hello_serv[3])
// 	fmt.Printf("voici l'id de la requêt hello du serveur %d\n", id)

// 	// Il faut envoyer l'id de la requête hello DU SERVEUR !
// 	msg_signed := create_HelloReply(ID_hello_serv, certif, privateKey)
// 	n, err := serv.Write(msg_signed)
// 	gest_err("send_helloReply_to_serv", err)
// 	fmt.Printf("\n%d octets ont été envoyé au serveur ! passons au p2p...\n", n)
// }

// func get_addr_of_peers_any(peers []string) []string {
// 	// on choisit au hasard un pair au hasard du serveur 
// 	// peer := peers[0]
// 	peer := "jch2"

// 	addresses_of_peer := obtain_Addresses_of_url("/peers/" + peer + "/addresses")

// 	return addresses_of_peer
// }

// func connect_to_peer_any(addresses_of_peer string) net.Conn {
// 	peer, err := net.Dial("udp", addresses_of_peer)
// 	gest_err("connect_to_peer_any", err)

// 	return peer
// }

// func send_to_client_hello(peer net.Conn, certificate []byte, privateKey *ecdsa.PrivateKey) {
// 	msg_hello := create_Hello(ID, certificate, privateKey)
// 	n, err := peer.Write(msg_hello)
// 	gest_err("send_to_client_hello", err) 

// 	fmt.Printf("%d octets envoyé !\n", n)
// }

// func receive_hello_reply_from_peer(peer net.Conn) []byte {
// 	buf_rd := make([]byte, 1024)

// 	for true {
// 		buf_rd_bis := make([]byte, 1024)	
// 		n, err := peer.Read(buf_rd_bis)
// 		gest_err("receive_hello_reply_from_peer", err)

// 		buf_rd_bis = buf_rd_bis[:n]
// 		typ := buf_rd_bis[4]

// 		// vérifier type 
// 		if typ == 128 {
// 			buf_rd = buf_rd_bis
// 			break
// 		}
// 	}	

// 	print_datagramme(buf_rd)

// 	length := int(buf_rd[5]) << 8 + int(buf_rd[6])
// 	id := buf_rd[:4]

// 	body_reply := buf_rd[: 7+length]
// 	// 4 c'est la taille de l'extension et 128 du certificat contenu dans le body
// 	certificate := body_reply[7+4 : 7+4+128]	
// 	name := body_reply[7+4+128 : 7+length]
// 	fmt.Printf("voici le name : %s\n\n", string(name))
// 	// extraire la clé publique
// 	publicKeyOfPeer := certificate[:64]
// 	publicKeyOfPeerFormated := formatted_public_key(publicKeyOfPeer)
// 	signature := buf_rd[7+length : 7+length+SIZE_SIGNATURE]
// 	ok := verify_signature(signature, body_reply, &publicKeyOfPeerFormated)

// 	if ok {
// 		fmt.Printf("Le pair à bien envoyé Hello !\n\n")
// 	} else {
// 		fmt.Printf("Le pair n'a pas bien envoyé Hello...\n\n")
// 	}

// 	return id

// }

// func main() {	
// 	log.Printf("peer : %s\n", NAME)
// 	id := int(ID[0]) << 24 + int(ID[1]) << 16 + int(ID[2]) << 8 + int(ID[3])
// 	log.Printf("l'id : %d\n", id)

// 	addr_udp_serv := obtain_Addresses_of_url("/addresses")
// 	// on en aura besoin pour décoder les messages du serveur
// 	serverPublicKey := obtain_key()

// 	privateKey := generate_PrivateKey()
// 	publicKey := extract_PublicKey(privateKey)
// 	certificate := send_PublicKey_ToServ(publicKey, NAME)

// 	/*
// 		Le serveur renvoie : clé_publique_client:signature(clé_publique_client, clé_privé_serveur)
// 		On va donc procéder aux deux vérif (la clé_pub_cli + la signature)
// 	*/
// 	serverPublicKeyFormatted := formatted_public_key(serverPublicKey)
// 	ok := verify_signature(certificate[64:128], publicKey, &serverPublicKeyFormatted)
	
// 	if ok && bytes.Equal(publicKey, certificate[:64]) {
// 		fmt.Printf("c'est la bonne signature\n")
// 	}else {
// 		fmt.Printf("c'est pas la bonne\n")
// 	}
	
// 	// Envoie du hello au serveur et réception du HelloReply
// 	conn_serv := connect_udp_to_serv(addr_udp_serv)
// 	helloreply := send_Hello_To_serv(conn_serv, certificate, privateKey)
// 	decode_hello_reply(helloreply, serverPublicKeyFormatted)

// 	// Réception du Hello du serveur et envoie du HelloReply
// 	ID_hello_serv := decode_hello(conn_serv, serverPublicKeyFormatted)
// 	send_helloReply_to_serv(ID_hello_serv, conn_serv, certificate, privateKey)

// 	// récupérer la liste des pairs présent sur le serveur 
// 	peers := obtain_Peers()
// 	addresses_of_peer := get_addr_of_peers_any(peers)
// 	// le premier est ipv4 et le second est ipv6
// 	peer := connect_to_peer_any(addresses_of_peer[0])
// 	send_to_client_hello(peer, certificate, privateKey)

// 	_ = receive_hello_reply_from_peer(peer)


// }