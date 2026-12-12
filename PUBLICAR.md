# Publicar clpip en GitHub

Corre esto en tu Terminal nativa de macOS (ahí vive tu login de GitHub).

## 1. Identidad de git (solo si nunca la configuraste)
git config --global user.name "Julian Rodriguez"
git config --global user.email "TU_NOREPLY@users.noreply.github.com"
# Tu correo noreply está en GitHub -> Settings -> Emails

## 2. Primer commit
cd ~/Documents/clpip
git init
git add .
git commit -m "clpip 0.1.0: baterias JWT, honeytokens, higiene y MCP"
git branch -M main

## 3. Crear el repo y subir
# Opcion A (con GitHub CLI, si lo tienes): crea y sube en un paso
#   gh repo create JulianRodriguezETH/clpip --public --source=. --remote=origin --push
#
# Opcion B (sin gh): crea el repo vacio en https://github.com/new
#   (nombre: clpip, sin README), y luego:
git remote add origin https://github.com/JulianRodriguezETH/clpip.git
git push -u origin main

# Si el push pide usuario/clave: GitHub ya no acepta contrasena,
# usa un Personal Access Token como clave (github.com/settings/tokens).
