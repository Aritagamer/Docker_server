#!/bin/bash
# Script para versionar el docker-compose.yml

# Ruta de la carpeta de versiones
VERSION_DIR="versioning"

# Crear carpeta si no existe
mkdir -p "$VERSION_DIR"

# Contar versiones existentes
count=$(ls "$VERSION_DIR"/docker-compose-v*.yml 2>/dev/null | wc -l)
next_version=$((count + 1))

# Definir nombre de salida
version_file="$VERSION_DIR/docker-compose-v${next_version}.yml"

# Obtener mensaje (si existe)
message="$*"
if [ -z "$message" ]; then
    message="Versión $next_version"
fi

# Crear archivo con comentario al inicio
{
    echo "# $message"
    cat docker-compose.yml
} > "$version_file"

echo "✅ Se creó $version_file con mensaje: \"$message\""
