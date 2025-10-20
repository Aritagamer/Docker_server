# dhcp_client_stable.py
from scapy.all import *
import os, random, time
from scapy.all import AsyncSniffer

IFACE = os.getenv("IFACE", "eth0")
conf.iface = IFACE
# Usa libpcap (más fiable en contenedores)
conf.use_pcap = True

# Usa la MAC real de la interfaz del contenedor (estable)
CLIENT_MAC = os.getenv("CLIENT_MAC", str(RandMAC())) 
CLIENT_XID = random.randint(1, 0xFFFFFFFF)

def mac2str(mac):
    mac_bytes = bytes.fromhex(mac.replace(":", ""))
    return mac_bytes + b'\x00' * (16 - len(mac_bytes))

def build_discover():
    ether = Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
    ip = IP(src="0.0.0.0", dst="255.255.255.255")
    udp = UDP(sport=68, dport=67)
    bootp = BOOTP(chaddr=mac2str(CLIENT_MAC), xid=CLIENT_XID)
    dhcp = DHCP(options=[("message-type", "discover"), ("param_req_list", [1,3,6,15]), "end"])
    return ether/ip/udp/bootp/dhcp

def build_request(offered_ip, server_id):

    # Enviar REQUEST
    ether = Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
    ip = IP(src="0.0.0.0", dst="255.255.255.255")
    udp = UDP(sport=68, dport=67)
    bootp = BOOTP(chaddr=mac2str(CLIENT_MAC), xid=CLIENT_XID)
    dhcp = DHCP(options=[("message-type", "request"),
                         ("requested_addr", offered_ip),
                         ("server_id", server_id),
                         "end"])
    return ether/ip/udp/bootp/dhcp

def filter_offer_pkt(pkt):
    if not pkt.haslayer(DHCP) or BOOTP not in pkt:
        return False
    # Construye dict seguro de opciones
    opts = {}
    for o in pkt[DHCP].options:
        if isinstance(o, tuple):
            opts[o[0]] = o[1]
    msg = int( opts.get("message-type") )
    xid =  pkt[BOOTP].xid
    if msg == 2 and xid == CLIENT_XID:
        dst = pkt[Ether].dst.lower() if pkt[Ether].dst else ""
        if dst in ["ff:ff:ff:ff:ff:ff", CLIENT_MAC.lower()]:
            return True
    return False

def filter_ack_pkt(pkt):
    if  not pkt.haslayer(DHCP) or BOOTP not in pkt:
        return False
    opts = {}
    for o in pkt[DHCP].options:
        if isinstance(o, tuple):
            opts[o[0]] = o[1]
    msg = opts.get("message-type")
    xid = pkt[BOOTP].xid
    print(f"DEBUG: ACK filter msg={msg} xid={xid}")
    if msg == 5 and xid == CLIENT_XID:
        dst = pkt[Ether].dst.lower() if pkt[Ether].dst else ""
        if dst in ["ff:ff:ff:ff:ff:ff", CLIENT_MAC.lower()]:
            return True
    return False

def discover_and_get_offer(timeout=5):
    # Inicia captura antes de enviar para no perder paquetes
    sniffer = AsyncSniffer(iface=IFACE, filter="udp and (port 67 or port 68)",
                           store=True, promisc=True)
    sniffer.start()
    pkt = build_discover()
    sendp(pkt, iface=IFACE, verbose=False)
    print(f"[CLIENT] DHCPDISCOVER sent (XID={CLIENT_XID}) MAC={CLIENT_MAC}")
    time.sleep(2)  # pequeño margen para que llegue oferta
    sniffer.stop()
    	
    pkts = sniffer.results if hasattr(sniffer, "results") else sniffer.sniffed
   
    # Buscar el primer OFFER que coincida
    for p in pkts:
   
        if filter_offer_pkt(p):
            return p
    return None
def request_and_get_ack(offer_pkt, timeout=5):
    offered_ip = offer_pkt[BOOTP].yiaddr
    server_id = offer_pkt[BOOTP].siaddr
    for opt in offer_pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] == "server_id":
            server_id = opt[1]
            break
    
    # Sniffer para ACK
    sniffer = AsyncSniffer(iface=IFACE, filter="udp and (port 67 or port 68)",
                           store=True, promisc=True)
    sniffer.start()
    pkt = build_request(offered_ip, server_id)
    sendp(pkt, iface=IFACE, verbose=False)
    print(f"[CLIENT] DHCPREQUEST sent for {offered_ip}")
    time.sleep(2)
    sniffer.stop()
    pkts = sniffer.results if hasattr(sniffer, "results") else sniffer.sniffed
    for p in pkts:
        if filter_ack_pkt(p):
            return p
    return None

if __name__ == "__main__":
    print(f"Client running on iface: {IFACE} MAC: {CLIENT_MAC}")
    offer = discover_and_get_offer(timeout=10)
    if not offer:
        print("[CLIENT] ❌ No offer received")
        exit(1)
    print(f"[CLIENT] 🟡 Offer received: {offer[BOOTP].yiaddr}")
    ack = request_and_get_ack(offer, timeout=10)
    if ack:
        print(f"[CLIENT] 🟢 ACK received — IP lease confirmed: {ack[BOOTP].yiaddr}")
    else:
        print("[CLIENT] ❌ No ACK received")
