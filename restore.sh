#!/bin/bash
# Script para recuperar una versión específica del docker-compose

# Validar argumento
if [ -z "$1" ]; then
    echo "❌ Uso: $0 <numero_de_version>"
    exit 1
fi

version=$1
version_file="versioning/docker-compose-v${version}.yml"
target_file="docker-compose.yml"

# Verificar que exista la versión
if [ ! -f "$version_file" ]; then
    echo "❌ No existe la versión $version"
    exit 1
fi

# Copiar archivo
cp "$version_file" "$target_file"

echo "✅ Se recuperó la versión $version como $target_file"
