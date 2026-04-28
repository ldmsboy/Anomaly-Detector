<div align="center">

<img src="./logo.png" alt="AnomalyDetector Pro Logo" width="25%">

# 🛡️ AnomalyDetector Pro - Next-Gen Security
**Sistema avanzado de monitorización heurística, análisis de tráfico y defensa activa perimetral (Zero-Trust).**

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Windows 11](https://img.shields.io/badge/Windows%2011-0078D4?style=for-the-badge&logo=windows-11&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-FFD43B?style=for-the-badge&logo=python&logoColor=black)
![License](https://img.shields.io/badge/License-Copyright%20(All%20Rights%20Reserved)-red?style=for-the-badge)

<br>
<a href="https://www.linkedin.com/in/ldmsboy"><img src="https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>
<a href="https://peerlist.io/ldmsboy"><img src="https://img.shields.io/badge/Peerlist-00CA51?style=for-the-badge&logo=peerlist&logoColor=white" alt="Peerlist"></a>
<a href="https://x.com/LuisDaniel38815"><img src="https://img.shields.io/badge/X-000000?style=for-the-badge&logo=x&logoColor=white" alt="X"></a>
<a href="https://www.instagram.com/ldmsboy/"><img src="https://img.shields.io/badge/Instagram-E4405F?style=for-the-badge&logo=instagram&logoColor=white" alt="Instagram"></a>
<a href="https://www.facebook.com/ldmsboy/"><img src="https://img.shields.io/badge/Facebook-1877F2?style=for-the-badge&logo=facebook&logoColor=white" alt="Facebook"></a>
<br><br>

---
</div>

## 📖 Descripción Técnica

**AnomalyDetector Pro** es un aplicativo de ciberseguridad para entornos de escritorio Windows, diseñado bajo los rigurosos estándares de una arquitectura **Zero-Trust**. Su núcleo de procesamiento realiza operaciones de *packet sniffing* a nivel de la capa de enlace y red para identificar anomalías heurísticas, realizar trazabilidad geoespacial de amenazas y ejecutar contramedidas de mitigación en tiempo real.

Esta herramienta abandona las aproximaciones tradicionales basadas en firmas, apostando por el análisis en tiempo de ejecución de las cabeceras TCP/UDP/ICMP/ARP y la vectorización de conexiones mediante algoritmos de grafos.

## 🚀 Capacidades Core (Core Features)

* **Deep Packet Inspection (DPI):** Interceptación asíncrona de tráfico mediante la librería `scapy`, evaluando la volumetría de peticiones, frecuencias anómalas (protección contra DDoS/Flood) y escaneos de puertos silentes.
* **Geolocalización Forense Offline:** Integración nativa con las bases de datos locales MaxMind `GeoLite2` acopladas a motores de renderizado `tkintermapview`, garantizando la resolución topológica de direcciones IP sin depender de APIs de terceros (previniendo fugas de telemetría).
* **Automated Threat Mitigation:** Políticas de bloqueo activo ("Blacklisting") persistentes, orquestadas mediante inserciones transaccionales seguras en una base de datos local (SQLite3).
* **Mapeo Topológico mediante Grafos:** Procesamiento de las correlaciones origen-destino apoyado en `networkx` para renderizado topológico del tráfico interceptado.
* **Informes de Auditoría Criptográficos:** Pipeline de volcado de datos forenses a formatos invariables (PDF) mediante `reportlab`, permitiendo la revisión gerencial post-mortem de las infracciones.

## 🏗️ Stack Tecnológico & Arquitectura

* **Core Backend:** Python 3.11+
* **Packet Processing:** Scapy
* **Graph & Data Analytics:** NetworkX, Pandas, Matplotlib
* **UI/UX Framework:** CustomTkinter (High-DPI scaling, Dark Mode native)
* **Datastore Layer:** SQLite3 (Transacciones ACID)
* **Packaging & Deployment:** PyInstaller & MSIX AppxManifest.

## ⚙️ Build & Configuración (Deployment)

Para compilar y ejecutar este proyecto a partir del código fuente en un entorno Windows:

### 1. Clonación e Instalación de Dependencias
Asegúrese de contar con un entorno virtual limpio y ejecute:
```bash
git clone https://github.com/ldmsboy/AnomalyDetectorPro.git
cd AnomalyDetectorPro
python -m venv .venv
source .venv/Scripts/activate  # o .venv\Scriptsctivate.bat en CMD
pip install -r requirements.txt
```

### 2. Dependencias de Sistema Críticas
* **WinPcap / Npcap:** Es **estrictamente necesario** instalar el controlador de red `Npcap` (en modo compatibilidad WinPcap) en el host Windows para que `scapy` pueda enlazar los sockets promiscuos a las interfaces de red físicas.
* **Bases de Datos GeoLite2:** Por cuestiones de licenciamiento, debe descargar el archivo `GeoLite2-City.mmdb` directamente desde [MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) e inyectarlo en la raíz del proyecto.

### 3. Ejecución en Modo Desarrollo
Ejecute el script principal con privilegios elevados (requerido para *sniffing* en interfaces físicas):
```bash
python modern_anomaly_detector2.py
```

### 4. Empaquetado de Producción
El repositorio provee los artefactos necesarios para transpilar la solución a un binario PE32+ (`.exe`) nativo o a un paquete MSIX para distribución empresarial:
* **Generación de Binario:** Referirse al archivo `AnomalyDetector.spec` y compilar vía PyInstaller.
* **Empaquetado MSIX:** Ejecutar la rutina en PowerShell mediante `build_msix.ps1` (Requiere certificado PFX válido para firma de código).

## ⚖️ Licencia y Términos de Uso

Todo el código fuente y activos gráficos aquí expuestos están sujetos a la licencia estipulada en el archivo `EULA.txt`. 
**No Open Source:** El código es expuesto con propósitos de portafolio y evaluación arquitectónica (Read-only). Queda estrictamente prohibida la redistribución, alteración, bifurcación no autorizada o comercialización de sus componentes. **(Copyright © All Rights Reserved)**.
