from flask import Flask, request, render_template
import os
import subprocess
import re
import signal
import json

def handle_exit(signum, frame):
    print("\n🟥 Deteniendo aplicación web...")
    os._exit(0)

signal.signal(signal.SIGINT, handle_exit)
signal.signal(signal.SIGTERM, handle_exit)

app = Flask(__name__, template_folder="./front")
DATA_DIR = "./data"
LEASE_FILE = "./data/leases" 
os.makedirs(DATA_DIR, exist_ok=True)

def obtener_mac(ip):
    """Busca la MAC correspondiente a una IP en el archivo JSON de leases."""
    mac_l = None
    try:
        with open(LEASE_FILE, "r") as f:
            leases = json.load(f)
        for mac, info in leases.items():
            if info.get("ip") == ip:
                mac_l = mac.lower()
    except Exception as e:
        print(f"[Error obtener_mac] {e}")
    finally:
        f.close()
        return mac_l


def eliminar_mac_de_archivo(mac, filepath):
    """Elimina una MAC de un archivo si existe."""
    if not os.path.exists(filepath):
        return
    with open(filepath, "r") as f:
        lineas = [l.strip() for l in f.readlines()]
    nuevas = [l for l in lineas if l != mac]
    if nuevas != lineas:
        with open(filepath, "w") as f:
            for l in nuevas:
                f.write(l + "\n")

def agregar_mac_a_archivo(mac, filepath):
    """Agrega una MAC al archivo si no está."""
    mac = mac.strip().lower()
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            if mac in [l.strip().lower() for l in f.readlines()]:
                return
    with open(filepath, "a") as f:
        f.write(mac + "\n")

@app.route("/", methods=["GET", "POST"])
def index():
    mensaje = ""
    if request.method == "POST":
        numero = request.form.get("numero")
        ip_origen = request.headers.get('X-Real-IP', request.remote_addr) #, request.remote_addr) #request.remote_addr
        mac = obtener_mac(ip_origen)

        if not mac:
            mensaje = f"No se pudo obtener la MAC de {ip_origen}."
        else:
            tercer_octeto = ip_origen.split(".")[2]
            origen = os.path.join(DATA_DIR, f"{tercer_octeto}")
            destino = os.path.join(DATA_DIR, f"{numero}")

            eliminar_mac_de_archivo(mac, origen)
            agregar_mac_a_archivo(mac, destino)
            mensaje = f"✅ {mac} movida de la red {tercer_octeto} a la red {numero}"

    return render_template("index.html", mensaje=mensaje)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
