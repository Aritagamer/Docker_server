from scapy.all import *
import random
import time
import os
import signal
import json
import threading
# ======================================================
# Configuración base
# ======================================================

running = True

def handle_exit(signum, frame):
    global running
    running = False
    print("\n🟥 Deteniendo servidor DHCP...")

signal.signal(signal.SIGINT, handle_exit)
signal.signal(signal.SIGTERM, handle_exit)

particulars = {
    "100": {
        "SERVER_IP": "192.168.100.250",
        "LEASE_TIME": 60,
        "GATEWAY_IP": "192.168.100.1",
        "SUBNET_MASK": "255.255.255.0",
        "DNS_SERVER": "8.8.8.8",
        "DOMAIN_NAME": "lan",
        "IP_POOL": [f"192.168.100.{i}" for i in range(10, 51)]
    }
}

neted_macs = []
leases = {}

# ======================================================
# Funciones auxiliares
# ======================================================

def search_option(dhcp_options, key):
    for option in dhcp_options:
        if option[0] == key:
            return option[1]
    return None

def next_ip(ip_pool):
    for ip in ip_pool:
        if ip not in [l["ip"] for l in leases.values()]:
            return ip
    return None

# ======================================================
# Funciones de envío
# ======================================================

def send_offer(pkt, offered_ip, sock):
    mac = pkt[Ether].src
    xid = pkt[BOOTP].xid
    net_id = "100"
    for entry in neted_macs:
        if entry["mac"] == mac:
            net_id = entry["net"]
            break
    net = particulars[net_id]

    ether = Ether(src=get_if_hwaddr(conf.iface), dst="ff:ff:ff:ff:ff:ff")
    ip = IP(src=net["SERVER_IP"], dst="255.255.255.255")
    udp = UDP(sport=67, dport=68)
    bootp = BOOTP(op=2, yiaddr=offered_ip, siaddr=net["SERVER_IP"], chaddr=pkt[BOOTP].chaddr, xid=xid)
    dhcp = DHCP(options=[
        ("message-type", "offer"),
        ("server_id", net["SERVER_IP"]),
        ("lease_time", net["LEASE_TIME"]),
        ("subnet_mask", net["SUBNET_MASK"]),
        ("router", net["GATEWAY_IP"]),
        ("name_server", net["DNS_SERVER"]),
        ("domain", net["DOMAIN_NAME"]),
        "end"
    ])
    sendp(ether/ip/udp/bootp/dhcp, iface=conf.iface, socket=sock, verbose=False, iface_hint=False)
    print(f"🟡 Oferta {offered_ip} → {mac} subred {net_id} gateway {net['GATEWAY_IP']}")

def send_ack(pkt, offered_ip, sock):
    mac = pkt[Ether].src
    xid = pkt[BOOTP].xid
    net_id = "100"
    for entry in neted_macs:
        if entry["mac"] == mac:
            net_id = entry["net"]
            break
    net = particulars[net_id]
    ether = Ether(src=get_if_hwaddr(conf.iface), dst=pkt[Ether].src)
    ip = IP(src=net["SERVER_IP"], dst="255.255.255.255")
    udp = UDP(sport=67, dport=68)
    bootp = BOOTP(op=2, yiaddr=offered_ip, siaddr=net["SERVER_IP"], chaddr=pkt[BOOTP].chaddr, xid=xid)
    dhcp = DHCP(options=[
        ("message-type", "ack"),
        ("server_id", net["SERVER_IP"]),
        ("lease_time", net["LEASE_TIME"]),
        ("subnet_mask", net["SUBNET_MASK"]),
        ("router", net["GATEWAY_IP"]),
        ("name_server", net["DNS_SERVER"]),
        ("domain", net["DOMAIN_NAME"]),
        "end"
    ])
    sendp(ether/ip/udp/bootp/dhcp, iface=conf.iface, socket=sock, verbose=False, iface_hint=False)
    print(f"🟢 DHCPACK {offered_ip} → {mac} subred {net_id} xid:{xid}")

def send_nak(pkt, sock):
    mac = pkt[Ether].src
    net_id = "100"
    for entry in neted_macs:
        if entry["mac"] == mac:
            net_id = entry["net"]
            break
    net = particulars[net_id]
    server_ip = search_option(pkt[DHCP].options, "server_id") or search_option(pkt[IP].options, "src") or net["SERVER_IP"]

    ether = Ether(src=get_if_hwaddr(conf.iface), dst=pkt[Ether].src)
    ip = IP(src=server_ip, dst="255.255.255.255")
    udp = UDP(sport=67, dport=68)
    bootp = BOOTP(op=2, xid=pkt[BOOTP].xid, chaddr=mac)
    dhcp = DHCP(options=[("message-type", "nak"), ("server_id", server_ip), "end"])
    sendp(ether/ip/udp/bootp/dhcp, iface=conf.iface, socket=sock, verbose=False, iface_hint=False)
    print(f"🔴 DHCPNAK enviado a {mac} (server_id={server_ip})")

# ======================================================
# Manejadores principales
# ======================================================

def handle_dhcp(pkt, sock):
    mac = pkt[Ether].src
    net = "100"
    for entry in neted_macs:
        if entry["mac"] == mac:
            net = entry["net"]
            break

    if DHCP in pkt:
        msg_type = search_option(pkt[DHCP].options, "message-type")

        if msg_type == 1:  # DISCOVER
            offered_ip = leases.get(mac, {}).get("ip") or next_ip(particulars[net]["IP_POOL"])
            if not offered_ip:
                print("❌ Sin IPs disponibles")
                return
            leases[mac] = {"ip": offered_ip, "lease_end": time.time() + particulars[net]["LEASE_TIME"], "network": net}
            print(f"🔍 DHCPDISCOVER {mac} → ofreciendo {offered_ip} en red {net}")
            send_offer(pkt, offered_ip, sock)
            f = open(f"./dhcp/leases", "w")
            f.write(json.dumps(leases, indent=4))
            f.close()

        elif msg_type == 3:  # REQUEST
            requested_ip = search_option(pkt[DHCP].options, "requested_addr") or pkt[BOOTP].ciaddr
            print(f"🔍 DHCPREQUEST {mac} solicita {requested_ip}")
            if mac in leases and leases[mac]["ip"] == requested_ip and requested_ip.startswith(f"192.168.{net}."):
                send_ack(pkt, requested_ip, sock)
            else:
                if mac in leases:
                    del leases[mac]
                send_nak(pkt, sock)

def cleanup_leases():
    now = time.time()
    expired = [mac for mac, data in leases.items() if data["lease_end"] < now]
    for mac in expired:
        print(f"🔁 Lease vencido {mac} ({leases[mac]['ip']})")
        if now - leases[mac]["lease_end"] > 86400:
            del leases[mac]

def asign_net():
    global neted_macs
    networks = []
    for filename in os.listdir("./dhcp/"):
        if not filename.isdigit():
            continue
        if filename not in particulars:
            particulars[filename] = {
                "SERVER_IP": f"192.168.{filename}.1",
                "LEASE_TIME": 60,
                "GATEWAY_IP": f"192.168.{filename}.1",
                "SUBNET_MASK": "255.255.255.0",
                "DNS_SERVER": f"192.168.{filename}.1",
                "DOMAIN_NAME": f"lan_{filename}",
                "IP_POOL": [f"192.168.{filename}.{i}" for i in range(10, 51)]
            }
        print(f"🧭 Red particular detectada: {filename}")
        with open(f"./dhcp/{filename}", "r") as f:
            for mac in f:
                mac = mac.strip().replace("-", ":").lower()
                if not mac or mac.startswith("#"):
                    continue
                networks.append({"mac": mac, "net": filename})
            f.close()
    neted_macs = networks.copy()

def load_leases():
    global leases
    path = "./dhcp/leases"
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                leases = json.load(f)
            print(f"💾 {len(leases)} leases restaurados")
        except (json.JSONDecodeError, IOError):
            print("⚠️ No se pudieron cargar los leases previos, iniciando limpio.")
            leases = {}
    else:
        leases = {}

def get_packets():
    sock = conf.L2socket(iface=conf.iface)  # socket persistente
    while running:
        sniff(filter="udp and (port 67 or 68)", prn=lambda p: handle_dhcp(p, sock), store=False, count=1)

    sock.close()
# ======================================================
# Main
# ======================================================

def main():
    print(f"🚀 Servidor DHCP iniciado en interfaz {conf.iface}")
    load_leases()
    cleanup_leases()

    
    sniffer = threading.Thread(target=get_packets)
    sniffer.start()

    while running:
        print(f"\n{'_'*30} Inicio de ciclo {'_'*30}")
        asign_net()
        #sniff(filter="udp and (port 67 or 68)", prn=lambda p: handle_dhcp(p, sock), store=False, count=1)
        cleanup_leases()
        print(f"{'_'*30} Fin de ciclo {'_'*30}\n")
        time.sleep(30)

    
    sniffer.join()
    print("🟥 Servidor detenido correctamente.")

if __name__ == "__main__":
    main()
