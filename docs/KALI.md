# StackSentry en Kali Linux

StackSentry está diseñado para ejecutarse sin privilegios. No uses `sudo stacksentry`: elevar el
escáner ampliaría innecesariamente el impacto de cualquier fallo en una dependencia o respuesta
remota malformada.

## Instalación rápida

```bash
sudo apt update
sudo apt install -y git python3 python3-venv
git clone <repository-url> stacksentry
cd stacksentry
chmod +x install.sh
./install.sh
stacksentry --help
```

## Laboratorio local reproducible

Puedes comprobar el detector sin apuntar a sistemas externos:

```bash
python3 -m http.server 8080
stacksentry scan http://127.0.0.1:8080
```

Para probar firmas específicas conviene usar los tests y respuestas HTTP simuladas. El modo
predeterminado realiza una única navegación GET con redirecciones limitadas. `--active` queda
reservado para sondas adicionales seguras y nunca debe ejecutar exploits.

## Distribución

La vía recomendada en Kali es el entorno virtual gestionado por `install.sh`. Evita `pip install`
global porque las versiones modernas de Debian/Kali protegen el entorno Python del sistema mediante
PEP 668.

