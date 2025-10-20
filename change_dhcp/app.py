from flask import Flask, request, render_template
import os
import subprocess
import re

app = Flask(__name__, template_folder="../front/templates")
DATA_DIR = "../data"
os.makedirs(DATA_DIR, exist_ok=True)

def obtener_mac(ip):
    """Obtiene la MAC usando 'arp -n' (solo LAN)."""
    try:
        salida = subprocess.check_output(["arp", "-n", ip]).decode()
        mac = re.search(r"(([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})", salida)
        if mac:
            return mac.group(1).lower()
    except Exception:
        pass
    return None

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
        ip_origen = request.remote_addr
        mac = obtener_mac(ip_origen)

        if not mac:
            mensaje = f"No se pudo obtener la MAC de {ip_origen}."
        else:
            tercer_octeto = ip_origen.split(".")[2]
            origen = os.path.join(DATA_DIR, f"{tercer_octeto}.txt")
            destino = os.path.join(DATA_DIR, f"{numero}.txt")

            eliminar_mac_de_archivo(mac, origen)
            agregar_mac_a_archivo(mac, destino)
            mensaje = f"✅ {mac} movida de {tercer_octeto}.txt → {numero}.txt"

    return render_template("index.html", mensaje=mensaje)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
