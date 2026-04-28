import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import threading
import time
import random
import webbrowser
import re
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
import networkx as nx
import pandas as pd
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pathlib
import tkintermapview
import geoip2.database
import sqlite3
import hashlib
import json
import os
import subprocess
import pystray
from PIL import Image
from pystray import MenuItem as item

# --- Gestión de Base de Datos (Persistencia) ---
# --- Gestión de Base de Datos (Persistencia) ---
class DatabaseManager:
    def __init__(self, db_name="security_log.db"):
        self.data_dir = self._get_data_dir()
        self.db_path = os.path.join(self.data_dir, db_name)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.create_tables()

    def _get_data_dir(self):
        # Guardar en %APPDATA%/DetectorAnomalias para tener permisos de escritura
        app_data = os.getenv('APPDATA')
        data_dir = os.path.join(app_data, "DetectorAnomalias")
        if not os.path.exists(data_dir):
            os.makedirs(data_dir)
        return data_dir

    def create_tables(self):
        cursor = self.conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                level TEXT,
                message TEXT
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                timestamp TEXT,
                unblock_time TEXT
            )
        ''')
        self.conn.commit()

    def add_log(self, timestamp, level, message):
        cursor = self.conn.cursor()
        cursor.execute("INSERT INTO logs (timestamp, level, message) VALUES (?, ?, ?)", (timestamp, level, message))
        self.conn.commit()

    def get_logs(self, limit=100):
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT timestamp, level, message FROM logs ORDER BY id DESC LIMIT ?", (limit,))
            return cursor.fetchall()
        except sqlite3.OperationalError:
            return []

# --- Gestión de Licencias (Modelo Freemium) ---
class LicenseManager:
    def __init__(self):
        self.data_dir = self._get_data_dir()
        self.license_file = os.path.join(self.data_dir, "license.key")
        self.is_pro = self.check_license()

    def _get_data_dir(self):
        app_data = os.getenv('APPDATA')
        data_dir = os.path.join(app_data, "DetectorAnomalias")
        if not os.path.exists(data_dir):
            os.makedirs(data_dir)
        return data_dir

    def check_license(self):
        if not os.path.exists(self.license_file):
            return False
        try:
            with open(self.license_file, "r") as f:
                key = f.read().strip()
            # Validación simulada
            valid_hash = hashlib.sha256("usuario@pro.com".encode()).hexdigest()
            return key == valid_hash
        except:
            return False

    def activate_license(self, key):
        try:
            with open(self.license_file, "w") as f:
                f.write(key)
            self.is_pro = self.check_license()
            return self.is_pro
        except Exception:
            return False

# --- Gestión de Defensa Activa (Firewall) ---
class FirewallManager:
    def __init__(self, license_manager):
        self.license_manager = license_manager

    def block_ip(self, ip_address):
        if not self.license_manager.is_pro:
            return False, "Requiere Licencia PRO"
        
        # Comando para añadir regla de firewall (Requiere Admin)
        rule_name = f"Block_Anomaly_{ip_address}"
        try:
            # Verificar si ya existe (simplificado, intentamos añadir y capturamos error si duplica)
            cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip_address}'
            
            # Ejecutar comando oculto
            subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True, "IP Bloqueada en Firewall"
        except subprocess.CalledProcessError:
            return False, "Error al ejecutar Firewall (¿Faltan permisos?)"
        except Exception as e:
            return False, f"Error: {str(e)}"

# --- Lógica de Grafo y Detección (Sin cambios) ---
class TrafficGraph:
    """
    Construye un grafo de tráfico de red en tiempo real usando networkx
    y detecta anomalías basadas en el volumen de tráfico y escaneos.
    
    """
    def __init__(self, gui_callback, firewall_manager):
        self.graph = nx.DiGraph()
        self.log_alert = gui_callback
        self.firewall_manager = firewall_manager
        self.anomalous_nodes = set()
        self.volume_anomaly_threshold = 1000 # Aumentado para reducir falsos positivos
        self.port_scan_threshold = 30 # Aumentado para ser menos sensible
        self.known_nodes_count = 0 # Para optimizar el redibujado del grafo
        self.port_scan_tracker = {}
        # --- Nueva detección: Puertos no estándar ---
        # Se han añadido más puertos comunes para evitar alertas en navegación normal y desarrollo
        self.common_ports = {
            20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 
            3306, 3389, 5432, 8000, 8080, 8443, 5000, 5900, 6379, 27017
        }
        self.reported_non_standard = set() # Para evitar alertas repetidas

        # --- Atributos para estadísticas ---
        self.protocol_counts = {}
        self.packets_since_last_update = 0
        self.last_stat_time = time.time()

    def process_packet(self, packet):
        self.analyze_and_log_packet(packet)
        if IP in packet:
            src_ip, dst_ip = packet[IP].src, packet[IP].dst
            self.update_graph(src_ip, dst_ip)
            self.detect_volume_anomalies(src_ip, dst_ip)
            if TCP in packet or UDP in packet:
                self.detect_port_scan(src_ip, dst_ip, packet.dport)
                self.detect_non_standard_port_activity(src_ip, dst_ip, packet.dport)
        self.packets_since_last_update += 1

    def analyze_and_log_packet(self, packet):
        level, details = 'info', []
        if IP in packet:
            src_ip, dst_ip = packet[IP].src, packet[IP].dst
            details.append(f"{src_ip} -> {dst_ip}")
            if TCP in packet:
                level, flags = 'tcp', packet.sprintf('%TCP.flags%')
                details.append(f"Puerto TCP: {packet[TCP].sport}->{packet[TCP].dport} Banderas: {flags}")
            elif UDP in packet:
                level = 'udp'
                details.append(f"Puerto UDP: {packet[UDP].sport}->{packet[UDP].dport}")
            elif ICMP in packet:
                level = 'icmp'
                details.append(f"Tipo ICMP: {packet[ICMP].type}")
        elif ARP in packet:
            level, details = 'arp', [f"ARP: {packet.summary()}"]
        else:
            details.append(packet.summary())
        self.log_alert(" | ".join(details), level)
        self.protocol_counts[level] = self.protocol_counts.get(level, 0) + 1

    def update_graph(self, src, dst):
        if self.graph.has_edge(src, dst):
            self.graph[src][dst]['weight'] += 1
        else:
            self.graph.add_edge(src, dst, weight=1)

    def detect_volume_anomalies(self, src, dst):
        # La detección de anomalías no necesita cambios, es eficiente.
        weight = self.graph[src][dst]['weight']
        if weight > 0 and weight % self.volume_anomaly_threshold == 0:
            self.log_alert(f"ALERTA: Alto volumen de tráfico: {src} -> {dst} ({weight} pkts)", 'alert')
            self.anomalous_nodes.update([src, dst])

    def detect_port_scan(self, src, dst, port):
        ports = self.port_scan_tracker.setdefault(src, {}).setdefault(dst, set())
        if port not in ports:
            ports.add(port)
        if len(ports) == self.port_scan_threshold:
            self.log_alert(f"ALERTA: Posible escaneo de puertos: {src} -> {dst}", 'alert')
            self.anomalous_nodes.add(src)
            # Defensa Activa: Bloquear IP
            success, msg = self.firewall_manager.block_ip(src)
            if success:
                self.log_alert(f"DEFENSA ACTIVA: {src} bloqueada automáticamente.", "alert")
            elif "Requiere" in msg:
                self.log_alert(f"SUGERENCIA: Adquiera PRO para bloquear {src} automáticamente.", "info")

    def detect_non_standard_port_activity(self, src, dst, dport):
        """Detecta conexiones a puertos que no son comúnmente utilizados para servicios conocidos."""
        # Consideramos puertos registrados (1024-49151) que no están en nuestra lista de comunes.
        # Esto ayuda a ignorar los puertos efímeros de rango alto.
        is_unusual = dport not in self.common_ports and 1024 <= dport < 49152
        connection_id = (src, dst, dport)

        if is_unusual and connection_id not in self.reported_non_standard:
            self.log_alert(f"ALERTA: Actividad en puerto no estándar: {src} -> {dst}:{dport}", 'alert')
            self.anomalous_nodes.add(src)
            self.reported_non_standard.add(connection_id)

    def get_stats(self):
        """Calcula y devuelve las estadísticas de red."""
        current_time = time.time()
        elapsed_time = current_time - self.last_stat_time
        if elapsed_time > 0:
            pps = self.packets_since_last_update / elapsed_time
        else:
            pps = 0
        self.last_stat_time = current_time
        self.packets_since_last_update = 0
        return pps, self.protocol_counts

# --- Interfaz Gráfica Moderna con CustomTkinter ---
class ApplicationGUI(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Sistema de Detección de Anomalías")
        self.geometry("1200x850")
        
        # Intentar cargar icono
        try:
            self.iconbitmap("app_icon.ico")
        except:
            pass
            
        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue") # Tema base de CustomTkinter
        
        # Fuente Global
        self.main_font = ("Segoe UI", 12)
        self.header_font = ("Segoe UI", 16, "bold")
        self.title_font = ("Segoe UI", 20, "bold")

        # --- Definición de Temas ---
        # --- Definición de Temas (Estilo Windows 11 / Moderno) ---
        self.themes = {
            "Hacker": ("#000000", "#0D0D0D", "#00FF00", "#FF0000", "#00FFFF", "#FFA500"),
            "Equipo Azul": ("#202020", "#2b2b2b", "#61dafb", "#ff6b6b", "#f9f9f9", "#ffffff"), # Pseudo-Dark Mode Moderno
            "Apple": ("#f3f3f3", "#ffffff", "#007AFF", "#FF3B30", "#34C759", "#1d1d1f") # Light Mode Limpio
        }
        self.protocol_colors = {
            "tcp": "#61dafb", "udp": "#ffca28", "icmp": "#d488ea", "arp": "#90caf9" # Colores pastel más suaves
        }

        self.current_theme_name = "Equipo Azul" # Tema por defecto
        self.is_running = False
        self.sniffing_thread = None
        self.log_data = []
        self.graph_pos = None # Para almacenar la posición de los nodos del grafo
        self.plotted_paths = set() # Para no volver a dibujar rutas ya existentes
        self.map_markers = [] # Lista para gestionar los marcadores del mapa
        
        self.map_markers = [] # Lista para gestionar los marcadores del mapa
        
        # --- Inicializar Managers Pro ---
        self.db_manager = DatabaseManager()
        self.license_manager = LicenseManager()
        self.firewall_manager = FirewallManager(self.license_manager)

        # Inicializar grafo pasando el firewall manager
        self.traffic_graph = TrafficGraph(self.log_alert, self.firewall_manager)
        self.geoip_reader = None

        self._setup_gui()
        self.apply_theme("Equipo Azul") # Tema por defecto
        
        # Cargar logs históricos
        self.load_historical_logs()

        # Configurar Tray (Cierre)
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

    def _setup_gui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- Contenedor Principal (Dashboard) ---
        self.main_container = ctk.CTkFrame(self, fg_color="transparent")
        self.main_container.grid(row=0, column=0, sticky="nsew")
        self.main_container.grid_columnconfigure(1, weight=1)
        self.main_container.grid_rowconfigure(0, weight=1)

        # --- Barra Lateral (Sidebar) ---
        self.sidebar_frame = ctk.CTkFrame(self.main_container, width=250, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        self.sidebar_frame.grid_rowconfigure(4, weight=1)

        # Título
        app_title = ctk.CTkLabel(self.sidebar_frame, text="Detector de\nAnomalías", font=self.title_font)
        app_title.grid(row=0, column=0, padx=20, pady=(20, 10))

        # Panel de Control
        control_panel = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        control_panel.grid(row=1, column=0, sticky="ew") # Removed padx/pady here to let children control it

        # --- Botones de Captura ---
        capture_frame = ctk.CTkFrame(control_panel, fg_color="transparent")
        capture_frame.pack(pady=20, padx=20, fill="x")
        
        self.capture_button = ctk.CTkButton(capture_frame, text="▶ Iniciar Captura", command=self.toggle_capture, height=40, font=("Segoe UI", 14, "bold"))
        self.capture_button.pack(fill="x")
        self.status_label = ctk.CTkLabel(capture_frame, text="Estado: Detenido", text_color="#F1FA8C")
        self.status_label.pack(pady=(10, 5))
        
        # Indicadores de Seguridad PRO
        self.security_status_frame = ctk.CTkFrame(capture_frame, fg_color="transparent")
        self.security_status_frame.pack(pady=10, fill="x")
        
        self.fw_status_label = ctk.CTkLabel(self.security_status_frame, text="🔥 Firewall: OFF", font=("Segoe UI", 11))
        self.fw_status_label.pack(anchor="w")
        self.tray_status_label = ctk.CTkLabel(self.security_status_frame, text="🛡️ 2do Plano: OFF", font=("Segoe UI", 11))
        self.tray_status_label.pack(anchor="w")
        self.db_status_label = ctk.CTkLabel(self.security_status_frame, text="💾 Base Datos: ON", font=("Segoe UI", 11), text_color="#64FFDA") # DB siempre ON ahora
        self.db_status_label.pack(anchor="w")

        self.update_pro_indicators()

        # --- Filtros ---
        filter_frame = ctk.CTkFrame(control_panel, fg_color="transparent")
        filter_frame.pack(pady=10, padx=20, fill="x") # Reduced top padding
        ctk.CTkLabel(filter_frame, text="Filtros de Captura").pack(anchor="w")
        self.ip_filter_entry = ctk.CTkEntry(filter_frame, placeholder_text="Dirección IP")
        self.ip_filter_entry.pack(pady=5, fill="x")
        self.port_filter_entry = ctk.CTkEntry(filter_frame, placeholder_text="Puerto")
        self.port_filter_entry.pack(pady=5, fill="x")
        self.proto_filter_combo = ctk.CTkComboBox(filter_frame, values=['Cualquiera', 'TCP', 'UDP', 'ICMP', 'ARP'], state='readonly')
        self.proto_filter_combo.set('Cualquiera')
        self.proto_filter_combo.pack(pady=5, fill="x")

        # --- Acciones Rápidas ---
        actions_frame = ctk.CTkFrame(control_panel, fg_color="transparent")
        actions_frame.pack(pady=10, padx=20, fill="x")
        
        # Botones Export y Tema
        self.export_button = ctk.CTkOptionMenu(actions_frame, values=["Exportar a...", "HTML", "XLSX", "PDF"], command=self.export_handler)
        self.export_button.pack(pady=5, fill="x")
        self.theme_combo = ctk.CTkOptionMenu(actions_frame, values=["Equipo Azul", "Hacker", "Apple"], command=self.apply_theme)
        self.theme_combo.pack(pady=5, fill="x")

        # Botón Pro (Si es free)
        self.pro_button = ctk.CTkButton(actions_frame, text="🔒 Activar PRO", fg_color="#FFD700", text_color="black", hover_color="#FFA500", command=self.show_license_dialog)
        self.pro_button.pack(pady=(0, 10), fill="x")
        
        # Botón Configuración (Icono Engranaje Simulado)
        self.settings_btn = ctk.CTkButton(self.sidebar_frame, text="⚙ Configuración", fg_color="transparent", border_width=1, command=self.show_settings_view)
        self.settings_btn.grid(row=5, column=0, padx=20, pady=20, sticky="s")

        # --- Sistema de Pestañas (Main Content) ---
        self.notebook = ctk.CTkTabview(self.main_container, corner_radius=10)
        self.notebook.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.notebook.add("Registro de Tráfico")
        self.notebook.add("Visualización del Grafo")
        self.notebook.add("Estadísticas")
        self.notebook.add("Guía de Uso")

        # --- Pestaña de Guía de Uso ---
        self._setup_guide_tab()

        # --- Pestaña de Log ---
        self.log_text = ctk.CTkTextbox(self.notebook.tab("Registro de Tráfico"), wrap=tk.WORD, state='disabled', corner_radius=8)
        self.log_text.pack(fill="both", expand=True)
        self.log_text.bind("<Button-3>", self.show_log_context_menu)
        
        # --- Pestaña de Grafo ---
        graph_frame = self.notebook.tab("Visualización del Grafo")
        self.fig = Figure(figsize=(5, 4), dpi=100)
        self.ax = self.fig.add_subplot(111)
        self.canvas = FigureCanvasTkAgg(self.fig, master=graph_frame)
        self.canvas.mpl_connect('button_press_event', self.on_graph_click)
        self.canvas.draw()
        self.canvas.get_tk_widget().pack(side=tk.TOP, fill=tk.BOTH, expand=1)
        self.update_graph_visualization()
        
        # --- Pestaña de Estadísticas ---
        stats_frame = self.notebook.tab("Estadísticas")
        stats_frame.grid_columnconfigure(0, weight=1)
        stats_frame.grid_rowconfigure(1, weight=1)

        # Frame para métricas de texto
        metrics_frame = ctk.CTkFrame(stats_frame, corner_radius=8)
        metrics_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        metrics_frame.grid_columnconfigure((0, 1, 2), weight=1)
        self.pps_label = ctk.CTkLabel(metrics_frame, text="PPS: 0.0", font=("", 16, "bold"))
        self.pps_label.grid(row=0, column=0, pady=10)
        self.total_packets_label = ctk.CTkLabel(metrics_frame, text="Paquetes Totales: 0", font=("", 16, "bold"))
        self.total_packets_label.grid(row=0, column=1, pady=10)

        # Frame para el gráfico de distribución
        dist_chart_frame = ctk.CTkFrame(stats_frame, corner_radius=8)
        dist_chart_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        self.stats_fig = Figure(figsize=(5, 3), dpi=100)
        self.stats_ax = self.stats_fig.add_subplot(111)
        self.stats_canvas = FigureCanvasTkAgg(self.stats_fig, master=dist_chart_frame)
        self.stats_canvas.get_tk_widget().pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=10, pady=10)
        self.update_stats_display()

        # --- Inicializar GeoIP y Mapa ---
        try:
            # Construir la ruta al archivo de la base de datos de forma robusta
            db_path = pathlib.Path(__file__).parent / 'GeoLite2-City.mmdb'
            self.geoip_reader = geoip2.database.Reader(db_path)
            self.notebook.add("Mapa de Amenazas")
            map_frame = self.notebook.tab("Mapa de Amenazas")
            self.map_widget = tkintermapview.TkinterMapView(map_frame, corner_radius=8)
            self.map_widget.pack(fill="both", expand=True)
            self.map_widget.set_position(40.416775, -3.703790) 
            self.map_widget.set_zoom(5)
        except:
             pass

        # --- Contenedor de Ajustes (Oculto Inicialmente) ---
        self.settings_container = ctk.CTkFrame(self, fg_color="transparent")
        self.settings_container.grid(row=0, column=0, sticky="nsew")
        self.settings_container.grid_columnconfigure(0, weight=1)
        
        # Header Ajustes
        st_header = ctk.CTkFrame(self.settings_container, height=60, corner_radius=0)
        st_header.pack(fill="x")
        ctk.CTkButton(st_header, text="← Volver", width=80, command=self.show_main_view).pack(side="left", padx=20, pady=15)
        ctk.CTkLabel(st_header, text="Configuración del Sistema", font=self.header_font).pack(side="left", padx=10)

        # Contenido Ajustes
        st_content = ctk.CTkScrollableFrame(self.settings_container)
        st_content.pack(fill="both", expand=True, padx=20, pady=20)
        
        # Tarjeta de Licencia
        lic_card = ctk.CTkFrame(st_content)
        lic_card.pack(fill="x", pady=10)
        ctk.CTkLabel(lic_card, text="Estado de la Suscripción", font=self.header_font).pack(anchor="w", padx=20, pady=(15,5))
        
        self.st_lic_status = ctk.CTkLabel(lic_card, text="VERSIÓN GRATUITA", font=("Segoe UI", 14, "bold"), text_color="gray")
        self.st_lic_status.pack(anchor="w", padx=20, pady=5)
        
        # Lista de beneficios
        self.benefits_frame = ctk.CTkFrame(lic_card, fg_color="transparent")
        self.benefits_frame.pack(anchor="w", padx=20, pady=10)
        
        # Tarjeta de Sistema
        sys_card = ctk.CTkFrame(st_content)
        sys_card.pack(fill="x", pady=10)
        ctk.CTkLabel(sys_card, text="Información del Sistema", font=self.header_font).pack(anchor="w", padx=20, pady=(15,5))
        ctk.CTkLabel(sys_card, text=f"Versión de App: 2.1.0 PRO-Ready").pack(anchor="w", padx=20, pady=2)
        ctk.CTkLabel(sys_card, text=f"Sistema Operativo: Windows 11 Fluent").pack(anchor="w", padx=20, pady=2)
        ctk.CTkButton(sys_card, text="Buscar Actualizaciones", command=lambda: self.show_centered_alert("Estás actualizado", "Tienes la última versión disponible.")).pack(anchor="w", padx=20, pady=20)
        
        # Ocultar ajustes al inicio
        self.settings_container.grid_forget()

    def show_main_view(self):
        self.settings_container.grid_forget()
        self.main_container.grid(row=0, column=0, sticky="nsew")

    def show_settings_view(self):
        self.main_container.grid_forget()
        self.settings_container.grid(row=0, column=0, sticky="nsew")
        self.update_settings_ui()

    def update_settings_ui(self):
        # Limpiar frame beneficios
        for widget in self.benefits_frame.winfo_children(): widget.destroy()
        
        if self.license_manager.is_pro:
            self.st_lic_status.configure(text="VERSIÓN PRO ACTIVA 👑", text_color="#FFD700")
            benefits = [("✅ Defensa Activa (Firewall)", "#64FFDA"), ("✅ Modo Segundo Plano (Tray)", "#64FFDA"), ("✅ Historial Ilimitado", "#64FFDA")]
        else:
            self.st_lic_status.configure(text="VERSIÓN GRATUITA", text_color="gray")
            benefits = [("🔒 Defensa Activa (Firewall)", "gray"), ("🔒 Modo Segundo Plano (Tray)", "gray"), ("🔒 Historial Ilimitado", "gray")]
            
        for text, color in benefits:
            ctk.CTkLabel(self.benefits_frame, text=text, text_color=color).pack(anchor="w")

    def show_centered_alert(self, title, message, level="info"):
        tk.messagebox.showinfo(title, message)

    def update_pro_indicators(self):
        if self.license_manager.is_pro:
            self.fw_status_label.configure(text="🔥 Firewall: ACTIVO", text_color="#64FFDA")
            self.tray_status_label.configure(text="🛡️ 2do Plano: LISTO", text_color="#64FFDA")
        else:
            self.fw_status_label.configure(text="🔥 Firewall: OFF (Free)", text_color="gray")
            self.tray_status_label.configure(text="🛡️ 2do Plano: OFF", text_color="gray")

    def apply_theme(self, theme_name):
        self.current_theme_name = theme_name
        BG, FG, ACCENT, ALERT, NODE, STATUS_OFF = self.themes[theme_name]
        ctk.set_appearance_mode("Dark" if theme_name != "Apple" else "Light")
        self.notebook.configure(fg_color=FG)
        self.log_text.configure(fg_color=FG)
        self.status_label.configure(text_color=STATUS_OFF)
        self.capture_button.configure(fg_color=ACCENT, text_color=BG if theme_name == "Apple" else "#000000")
        
        # Colores de protocolos
        self.log_text.tag_config('alert', foreground=ALERT)
        for proto, color in self.protocol_colors.items():
            self.log_text.tag_config(proto, foreground=color)
        
        self.update_graph_visualization()
        self.update_stats_display()
        
        # Actualizar tema del mapa
        if self.geoip_reader: # Solo si el mapa existe
            if theme_name in ["Hacker", "Equipo Azul"]:
                self.map_widget.set_tile_server("https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png")
            else: # Apple theme
                self.map_widget.set_tile_server("https://mt0.google.com/vt/lyrs=m&hl=en&x={x}&y={y}&z={z}&s=Ga", max_zoom=22)

    def toggle_capture(self):
        if not self.is_running: self.start_sniffing()
        else: self.stop_sniffing()

    def start_sniffing(self):
        self.is_running = True
        self.capture_button.configure(text="■ Detener Captura")
        if self.geoip_reader: # Solo si el mapa existe
            self.plotted_paths.clear() # Limpiar rutas al iniciar nueva captura
            self.map_widget.delete_all_path()
        self.status_label.configure(text="Estado: Capturando...", text_color=self.themes[self.current_theme_name][2])
        self.log_alert(">>> INICIANDO CAPTURA DE TRÁFICO <<<", "info")
        
        for widget in [self.ip_filter_entry, self.port_filter_entry, self.proto_filter_combo, self.theme_combo]:
            widget.configure(state='disabled')

        filter_parts = []
        if self.ip_filter_entry.get(): filter_parts.append(f"host {self.ip_filter_entry.get()}")
        if self.port_filter_entry.get(): filter_parts.append(f"port {self.port_filter_entry.get()}")
        if self.proto_filter_combo.get() != 'Cualquiera': filter_parts.append(self.proto_filter_combo.get().lower())
        bpf_filter = " and ".join(filter_parts)
        
        self.sniffing_thread = threading.Thread(target=self._sniffing_loop, args=(bpf_filter,), daemon=True)
        self.sniffing_thread.start()
        self.update_graph_visualization()
        self.update_stats_display()

    def stop_sniffing(self):
        if not self.is_running: return
        self.is_running = False
        self.capture_button.configure(text="▶ Iniciar Captura")
        self.status_label.configure(text="Estado: Detenido", text_color=self.themes[self.current_theme_name][5])
        self.log_alert(">>> CAPTURA DETENIDA <<<", "info")
        
        for widget in [self.ip_filter_entry, self.port_filter_entry, self.proto_filter_combo, self.theme_combo]:
            widget.configure(state='normal' if not isinstance(widget, ctk.CTkComboBox) else 'readonly')
        
        # Asegurarse de que el hilo ha terminado antes de continuar
        if self.sniffing_thread and self.sniffing_thread.is_alive(): self.sniffing_thread.join(timeout=1)

    def _sniffing_loop(self, bpf_filter):
        try:
            sniff(prn=self.traffic_graph.process_packet, filter=bpf_filter, stop_filter=lambda p: not self.is_running)
        except Exception as e:
            self.log_alert(f"ERROR_CRITICO: {e}", "alert")
        finally:
            if self.is_running: self.after(0, self.stop_sniffing)

    def log_alert(self, message, level="alert"):
        def _insert():
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
            self.log_data.append({'timestamp': timestamp, 'level': level, 'message': message})
            self.log_text.configure(state='normal')
            self.log_text.insert(tk.END, f"[{timestamp}] {message}\n", level)
            self.log_text.configure(state='disabled')
            self.log_text.see(tk.END)
            
            # Guardar en base de datos
            self.db_manager.add_log(timestamp, level, message)

            # Si es una alerta, intentar geolocalizar y plotear en el mapa
            if level == 'alert' and self.geoip_reader:
                ips = re.findall(r'\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b', message)
                if ips:
                    src_ip = ips[0]
                    dst_ip = ips[1] if len(ips) > 1 else None
                    self.plot_ip_on_map(src_ip, dst_ip)

        self.after(0, _insert)

    def plot_ip_on_map(self, src_ip, dst_ip=None):
        try:
            src_loc = self.geoip_reader.city(src_ip)
            if src_loc.location.latitude and src_loc.location.longitude:
                # Gestión de limpieza de marcadores antiguos
                if len(self.map_markers) >= 50:
                    oldest_marker = self.map_markers.pop(0)
                    oldest_marker.delete()
                
                # Añadir marcador para el origen de la amenaza
                marker = self.map_widget.set_marker(src_loc.location.latitude, src_loc.location.longitude, text=f"Anomalía: {src_ip}", text_color="red")
                self.map_markers.append(marker)
                
                self.map_widget.set_position(src_loc.location.latitude, src_loc.location.longitude) # Centrar en la última amenaza
                
                # Si hay destino, dibujar una línea
                if dst_ip and (src_ip, dst_ip) not in self.plotted_paths:
                    dst_loc = self.geoip_reader.city(dst_ip)
                    if dst_loc.location.latitude and dst_loc.location.longitude:
                        # Limpiar rutas antiguas si hay demasiadas
                        if len(self.plotted_paths) >= 50:
                            self.map_widget.delete_all_path() # Limpieza radical para evitar fugas, o implementar cola para rutas también
                            self.plotted_paths.clear()
                            
                        self.map_widget.set_path([(src_loc.location.latitude, src_loc.location.longitude), (dst_loc.location.latitude, dst_loc.location.longitude)], color="red", width=2)
                        self.plotted_paths.add((src_ip, dst_ip))
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass # IP privada o no encontrada en la DB

    def update_graph_visualization(self):
        self.ax.clear()
        BG, FG, ACCENT, ALERT, NODE, _ = self.themes[self.current_theme_name]
        self.fig.set_facecolor(FG)
        self.ax.set_facecolor(FG)
        
        G = self.traffic_graph.graph
        # Optimización: Recalcular el layout solo si hay nodos nuevos.
        # Esto evita el cálculo costoso de spring_layout en cada actualización.
        if G.number_of_nodes() > self.traffic_graph.known_nodes_count:
            self.traffic_graph.known_nodes_count = G.number_of_nodes()
            self.graph_pos = nx.spring_layout(G, pos=self.graph_pos, k=0.8, iterations=20, seed=42)

        if G.number_of_nodes() > 0:
            node_colors = [ALERT if node in self.traffic_graph.anomalous_nodes else NODE for node in G.nodes()]
            node_sizes = [200 + G.degree(node) * 100 for node in G.nodes()]
            
            nx.draw_networkx_nodes(G, self.graph_pos, ax=self.ax, node_color=node_colors, node_size=node_sizes, alpha=0.9)
            weights = [min(edata['weight'] * 0.3, 10) for _, _, edata in G.edges(data=True)]
            nx.draw_networkx_edges(G, self.graph_pos, ax=self.ax, width=weights, edge_color=ACCENT, alpha=0.6, arrows=True, arrowstyle='-|>', arrowsize=12)
            labels = nx.draw_networkx_labels(G, self.graph_pos, ax=self.ax, font_size=8, font_color=BG if self.current_theme_name == "Apple" else FG, font_weight='bold')
            for _, t in labels.items(): t.set_bbox(dict(facecolor=ACCENT, alpha=0.5, edgecolor='none'))

        self.ax.set_title("Grafo de Conexiones de Red", color=ACCENT)
        for spine in self.ax.spines.values(): spine.set_edgecolor(ACCENT)
        self.ax.tick_params(axis='x', colors=ACCENT)
        self.ax.tick_params(axis='y', colors=ACCENT)
        self.canvas.draw()
        
        # Actualizar el grafo más a menudo pero de forma más eficiente.
        if self.is_running: self.after(2000, self.update_graph_visualization)

    def update_stats_display(self):
        """Actualiza la pestaña de estadísticas."""
        if self.is_running:
            pps, protocol_counts = self.traffic_graph.get_stats()
            total_packets = sum(protocol_counts.values())

            self.pps_label.configure(text=f"PPS: {pps:.1f}")
            self.total_packets_label.configure(text=f"Paquetes Totales: {total_packets}")

            # Actualizar gráfico de tarta
            self.stats_ax.clear()
            BG, FG, ACCENT, _, _, _ = self.themes[self.current_theme_name]
            self.stats_fig.set_facecolor(FG)
            
            if protocol_counts:
                labels = protocol_counts.keys()
                sizes = protocol_counts.values()
                # Usar colores de protocolo si están definidos, si no, un color por defecto
                colors = [self.protocol_colors.get(label, ACCENT) for label in labels]

                self.stats_ax.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90,
                                  colors=colors,
                                  textprops={'color': ACCENT, 'fontweight': 'bold'})
                self.stats_ax.axis('equal')  # Asegura que el gráfico sea un círculo.
            
            self.stats_ax.set_title("Distribución de Protocolos", color=ACCENT)
            self.stats_canvas.draw()

        # Re-agendar la próxima actualización
        self.after(1000, self.update_stats_display)

    def show_log_context_menu(self, event):
        if self.is_running: return
        index = self.log_text.index(f"@{event.x},{event.y}")
        line = self.log_text.get(f"{index} linestart", f"{index} lineend")
        ips = re.findall(r'\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b', line)
        if ips:
            menu = tk.Menu(self, tearoff=0)
            # Usar un set para evitar IPs duplicadas en el menú
            for ip in set(ips):
                menu.add_command(label=f"Filtrar por IP: {ip}", command=lambda i=ip: self.set_ip_filter(i))
            menu.add_separator()
            for ip in set(ips):
                menu.add_command(label=f"Buscar reputación de {ip}", command=lambda i=ip: self.lookup_ip_reputation(i))
            menu.post(event.x_root, event.y_root)

    def on_graph_click(self, event):
        """Maneja el doble clic en un nodo del grafo para filtrar por esa IP."""
        if not event.dblclick or self.is_running or not self.graph_pos:
            return

        if event.inaxes != self.ax:
            return

        # Encontrar el nodo más cercano al clic
        min_dist = float('inf')
        clicked_node = None
        for node, pos in self.graph_pos.items():
            dist = ((pos[0] - event.xdata)**2 + (pos[1] - event.ydata)**2)**0.5
            if dist < min_dist:
                min_dist = dist
                clicked_node = node
        if clicked_node and min_dist < 0.1: # Umbral de distancia para considerar un clic válido
            self.set_ip_filter(clicked_node)

    def set_ip_filter(self, ip):
        self.ip_filter_entry.delete(0, tk.END)
        self.ip_filter_entry.insert(0, ip)

    def lookup_ip_reputation(self, ip_address):
        """Abre una pestaña en el navegador para buscar la reputación de la IP en AbuseIPDB."""
        url = f"https://www.abuseipdb.com/check/{ip_address}"
        webbrowser.open_new_tab(url)

    def export_handler(self, choice):
        self.export_button.set("Exportar a...")
        if choice == "HTML": self.export_to_html()
        elif choice == "XLSX": self.export_to_xls()
        elif choice == "PDF": self.export_to_pdf()

    def export_to_xls(self):
        if not self.log_data: return
        filepath = filedialog.asksaveasfilename(defaultextension=".xlsx", filetypes=[("Excel files", "*.xlsx")])
        if filepath: pd.DataFrame(self.log_data).to_excel(filepath, index=False)

    def export_to_html(self):
        if not self.log_data: return
        filepath = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML files", "*.html")])
        if not filepath: return
        BG, _, ACCENT, _, _, _ = self.themes[self.current_theme_name]
        style = f"<style>body{{background-color:{BG};color:{ACCENT};font-family:monospace}} table{{width:100%;border-collapse:collapse}} th,td{{border:1px solid {ACCENT};padding:8px}}</style>"
        html = f"<html><head><title>Registro</title>{style}</head><body><h1>Registro de Captura</h1>"
        html += pd.DataFrame(self.log_data).to_html(index=False)
        html += "</body></html>"
        with open(filepath, 'w') as f: f.write(html)

    def export_to_pdf(self):
        if not self.log_data: return
        filepath = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf")])
        if not filepath: return
        doc = SimpleDocTemplate(filepath, pagesize=letter)
        styles = getSampleStyleSheet()
        story = [Paragraph("Registro de Captura", styles['h1'])]
        for item in self.log_data:
            text = f"<b>Hora:</b> {item['timestamp']}<br/><b>Nivel:</b> {item['level']}<br/><b>Mensaje:</b> {item['message']}"
            story.append(Paragraph(text, styles['Normal']))
            story.append(Spacer(1, 12))
        try:
            doc.build(story)
        except Exception as e:
            self.log_alert(f"ERROR al crear PDF: {e}", "alert")

    def _setup_guide_tab(self):
        """Configura la pestaña de ayuda con una guía paso a paso."""
        guide_frame = ctk.CTkScrollableFrame(self.notebook.tab("Guía de Uso"), corner_radius=10)
        guide_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        guide_content = [
            ("Bienvenido", "Este sistema monitorea su red en busca de comportamientos extraños."),
            ("Versión PRO", 
             "La versión PRO incluye:\n"
             "- Bloqueo automático de IPs atacantes (Firewall).\n"
             "- Modo segundo plano (Bandeja del sistema).\n"
             "- Historial ilimitado."),
            ("Guía Rápida", 
             "1. Presione '▶ Iniciar Captura' en el panel izquierdo.\n"
             "2. Navegue por internet normalmente.\n"
             "3. Observe el 'Registro de Tráfico' para ver paquetes en tiempo real.\n"
             "4. Si el sistema detecta algo raro, aparecerá una ALERTA roja."),
            ("Mapa de Amenazas",
             "Muestra geolocalización de IPs sospechosas. Puntos rojos son orígenes de amenazas."),
            ("Grafo de Conexiones",
             "Visualiza quién se conecta con quién. Nodos grandes = mucho tráfico."),
            ("Solución de Problemas",
             "Si no ve tráfico capturado:\n"
             "- Asegúrese de tener instalado 'Npcap' (seleccione 'Install Npcap in WinPcap API-compatible Mode').\n"
             "- Ejecute el programa como Administrador.")
        ]
        
        for title, content in guide_content:
            ctk.CTkLabel(guide_frame, text=title, font=self.header_font, anchor="w").pack(fill="x", pady=(10, 5))
            ctk.CTkLabel(guide_frame, text=content, font=self.main_font, anchor="w", justify="left", wraplength=600).pack(fill="x", pady=(0, 10))

    def load_historical_logs(self):
        logs = self.db_manager.get_logs(50)
        self.log_text.configure(state='normal')
        for timestamp, level, message in reversed(logs):
            self.log_text.insert(tk.END, f"[{timestamp}] {message}\n", level)
        self.log_text.configure(state='disabled')
        self.log_text.see(tk.END)

    def update_license_ui(self):
        if hasattr(self, 'update_pro_indicators'): self.update_pro_indicators()
        if self.license_manager.is_pro:
            # self.license_label.configure(text="VERSIÓN PRO 👑", text_color="#FFD700") # Removed label, using indicators
            if hasattr(self, 'pro_button'): self.pro_button.pack_forget() # Ocultar botón comprar
        else:
            if hasattr(self, 'pro_button'): self.pro_button.pack(pady=10, fill="x") # Mostrar botón comprar si falta

    def show_license_dialog(self):
        dialog = ctk.CTkInputDialog(text="Ingrese su clave de licencia PRO:", title="Activar PRO")
        key = dialog.get_input()
        if key:
            if self.license_manager.activate_license(key):
                self.show_centered_alert("¡Éxito!", "¡Licencia PRO activada correctamente! Bienvenido al nivel superior.")
                self.update_license_ui()
                self.update_settings_ui() # Refrescar settings si está abierto
            else:
                self.show_centered_alert("Error", "Clave de licencia inválida.", "alert")

    def on_closing(self):
        if self.license_manager.is_pro:
            # Minimizar a bandeja si es PRO
            self.withdraw()
            image = Image.open("app_icon.ico")
            menu = (item('Mostrar', self.show_window), item('Salir', self.quit_app))
            self.tray_icon = pystray.Icon("name", image, "Detector de Anomalías", menu)
            
            # Ejecutar en hilo separado para no bloquear
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
        else:
            # Si es Free, cerrar normal (o preguntar)
            if tk.messagebox.askokcancel("Salir", "¿Desea salir? La versión PRO permite minimizar a la bandeja."):
                self.quit_app()

    def show_window(self, icon, item):
        self.tray_icon.stop()
        self.after(0, self.deiconify)

    def quit_app(self, icon=None, item=None):
        if hasattr(self, 'tray_icon'): self.tray_icon.stop()
        self.is_running = False
        self.destroy()
        sys.exit()

if __name__ == "__main__":
    import sys # Asegurar sys importado
    app = ApplicationGUI()
    app.mainloop()
