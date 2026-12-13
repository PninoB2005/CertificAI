# CertificAI

CertificAI es una aplicación web *full-stack* que implementa una
Autoridad de Certificación (CA) con fines académicos. Los usuarios
registrados obtienen una identidad digital, solicitan y reciben
certificados X.509 firmados por una CA raíz propia del proyecto, firman
documentos PDF mediante criptografía asimétrica, verifican firmas e
integridad de documentos y revocan certificados mediante la publicación
de una CRL.

El sistema incorpora un modelo de detección de anomalías basado en
`scikit-learn` que evalúa las solicitudes de certificados y genera
alertas para los administradores cuando identifica comportamientos
sospechosos.

> **Principio fundamental de seguridad: las claves privadas de los
> usuarios nunca se almacenan en el servidor.** Se generan en memoria,
> se cifran con una contraseña elegida por el usuario (PKCS#8), se
> entregan una sola vez para su descarga y después se descartan. Ninguna
> tabla de la base de datos contiene columnas para claves privadas. La
> clave privada de la CA se conserva únicamente como un archivo cifrado
> en reposo y nunca se entrega a los clientes.

## Integrantes

| Integrante | Nombre | Correo | 
|---|---|---|
| Integrante 1 | Pablo Andres Niño Barreto | pninob@unal.edu.co | 
| Integrante 2 | Andres Felipe Franco Sepulveda | afrancose@unal.edu.co | 
| Integrante 3 | Julian David Nieto Rodriguez | jnietoro@unal.edu.co | 

## Características principales

-   Registro de cuentas, hash de contraseñas mediante Argon2, inicio y
    cierre de sesión con JWT y recuperación de cuenta sin revelar si un
    correo está registrado.
-   Identidad digital y perfil individual (`/me`).
-   Inicialización de una CA raíz autofirmada y emisión de certificados
    X.509 (RSA-2048 o EC-P256), con números de serie únicos.
-   Descarga única de la clave privada cifrada durante la emisión del
    certificado.
-   Listado, detalle, exportación PEM/CRT, historial y revocación de
    certificados.
-   Exportación de la Lista de Certificados Revocados (CRL) en
    `/api/crl.pem`; certificado raíz público en `/api/ca/root.pem`.
-   Firma PDF desacoplada mediante SHA-256 y RSA-PSS/ECDSA.
-   Verificación de resumen (*digest*), firma, cadena de confianza,
    periodo de validez y estado de revocación, con seis etiquetas de
    resultado.
-   Evaluación de riesgo mediante IA (`IsolationForest` y una regla de
    detección de ráfagas), con alertas administrativas para solicitudes
    de riesgo medio o alto.
-   Paneles de usuario y administración, registro de auditoría e
    interfaz con temas claro y oscuro.

## Arquitectura

El sistema separa backend y frontend. Todas las operaciones
criptográficas se ejecutan en el backend mediante `cryptography` de
PyCA. El frontend no realiza operaciones criptográficas ni recibe claves
privadas.

``` text
Navegador (React SPA)
        │ HTTPS / JSON
        ▼
API FastAPI (/api, protegida con JWT)
        │
        ├── Capa de servicios
        │   ├── Criptografía y CA
        │   ├── Certificados
        │   ├── Firma y verificación
        │   ├── Auditoría y alertas
        │   └── Paneles y autenticación
        │
        ├── SQLAlchemy ORM ── PostgreSQL
        │
        └── Servicio de IA
            └── IsolationForest y evaluación de riesgo
```

-   **Backend:** API REST/JSON bajo `/api`, protegida mediante JWT. Las
    solicitudes se validan con esquemas Pydantic antes de modificar el
    estado y las acciones relevantes generan registros de auditoría de
    solo anexado.
-   **Capa de servicios:** `CryptoService` agrupa generación de claves,
    SHA-256, firma/verificación RSA-PSS y ECDSA, cifrado/descifrado
    PKCS#8 y serialización PEM. `CAService` inicializa la CA y emite
    certificados. `CertificateService` gestiona estados, listados,
    exportación y revocación. `SigningService` y `VerificationService`
    gestionan PDF. `AuditService`, `AlertService` y `DashboardService`
    respaldan las vistas de usuario y administración.
-   **Servicio de IA:** convierte las características de una solicitud
    en un nivel `{low, medium, high}` y expone
    `score_request(features)`. No importa módulos de criptografía, CA o
    firma ni manipula firmas o certificados (requisito R13.4).
-   **Autenticación y autorización:** JWT (`python-jose`), control de
    acceso basado en roles y restricciones de propiedad. Cada usuario
    tiene un único rol y solo puede consultar sus propios recursos,
    salvo las operaciones autorizadas para administradores.
-   **Persistencia:** PostgreSQL mediante SQLAlchemy 2.0 y migraciones
    Alembic.

La arquitectura y los criterios de aceptación completos están en
`.kiro/specs/certificai/design.md` y
`.kiro/specs/certificai/requirements.md`.

## Tecnologías utilizadas

  -----------------------------------------------------------------------
  Capa                                Tecnologías
  ----------------------------------- -----------------------------------
  Backend                             FastAPI, SQLAlchemy, Alembic,
                                      PostgreSQL, Pydantic y
                                      pydantic-settings

  Criptografía                        PyCA `cryptography` (RSA-PSS,
                                      ECDSA, X.509, PKCS#8 y CRL)

  Autenticación                       python-jose (JWT),
                                      passlib\[argon2\]

  PDF e IA                            PyMuPDF, scikit-learn
                                      (IsolationForest), NumPy

  Frontend                            React, Vite, TypeScript, Tailwind
                                      CSS, react-router-dom, axios,
                                      recharts y lucide-react

  Pruebas                             pytest e Hypothesis (backend);
                                      Vitest y @testing-library/react
                                      (frontend)
  -----------------------------------------------------------------------

## Estructura del proyecto

``` text
Proyecto/
├── README.md
├── backend/
│   ├── .env.example             Ejemplo de variables del backend
│   ├── alembic.ini              Configuración de Alembic
│   ├── requirements.txt         Dependencias de ejecución
│   ├── requirements-dev.txt     Dependencias de desarrollo y pruebas
│   ├── pyproject.toml           Configuración del proyecto y pytest
│   ├── migrations/versions/     Scripts de migración
│   ├── app/
│   │   ├── main.py              Fábrica de la aplicación FastAPI
│   │   ├── core/                Configuración, base de datos y seguridad
│   │   ├── models/              Modelos ORM
│   │   ├── schemas/             Esquemas Pydantic
│   │   ├── routers/             Rutas de la API
│   │   └── services/            Servicios de negocio
│   └── tests/                   Pruebas unitarias, integración y propiedades
└── frontend/
    ├── .env.example             Ejemplo de variables del frontend
    ├── package.json             Scripts y dependencias
    ├── vite.config.ts           Configuración de Vite y Vitest
    └── src/
        ├── main.tsx             Punto de entrada
        ├── AppRoutes.tsx        Enrutamiento
        ├── api/                 Cliente Axios y módulos de API
        ├── auth/                Autenticación y protecciones
        ├── theme/               Tema claro/oscuro
        ├── components/          Componentes de interfaz
        └── pages/               Páginas de la aplicación
```

## Requisitos previos

-   Python 3.11 o superior.
-   Node.js 18 o superior y npm.
-   PostgreSQL 14 o superior.
-   Git, si se va a clonar el repositorio.

Comprueba las versiones desde PowerShell:

``` powershell
python --version
node --version
npm --version
psql --version
```

## Instalación y configuración

### 1. Obtener el proyecto

Si descargaste el proyecto como ZIP, extrae la carpeta y abre PowerShell
en la raíz `Proyecto/`.

Si está publicado en GitHub:

``` powershell
git clone URL_DEL_REPOSITORIO
cd Proyecto
```

### 2. Crear la base de datos

Inicia el servicio de PostgreSQL. Desde `psql`, con una cuenta que tenga
permisos para crear roles y bases de datos, puedes ejecutar:

``` sql
CREATE USER certificai WITH PASSWORD 'CAMBIA_ESTA_CONTRASENA';
CREATE DATABASE certificai OWNER certificai;
```

Si ya tienes un usuario o una base de datos, utiliza sus datos en
`DATABASE_URL` en lugar de crear otros.

### 3. Instalar y configurar el backend

Desde la raíz del proyecto:

``` powershell
cd backend

# Crear el entorno virtual
python -m venv .venv

# Activarlo en PowerShell
.\.venv\Scripts\Activate.ps1

# Instalar dependencias de desarrollo y pruebas
python -m pip install -r requirements-dev.txt
```

Si PowerShell bloquea la activación, permite la ejecución solo en la
sesión actual:

``` powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

En macOS/Linux, activa el entorno con:

``` bash
source .venv/bin/activate
```

Crea el archivo local de configuración:

``` powershell
Copy-Item .env.example .env
```

Edita `backend/.env` y configura como mínimo:

``` dotenv
DATABASE_URL=postgresql+psycopg2://certificai:CAMBIA_ESTA_CONTRASENA@localhost:5432/certificai
JWT_SECRET=REEMPLAZA_POR_UN_SECRETO_ALEATORIO_LARGO
CA_KEY_PASSPHRASE=REEMPLAZA_POR_UNA_FRASE_SECRETA_SEGURA
```

Genera secretos únicos para tu instalación. No reutilices ejemplos ni
compartas este archivo.

### 4. Instalar y configurar el frontend

Abre una segunda terminal PowerShell en la raíz del proyecto:

``` powershell
cd frontend
npm install
Copy-Item .env.example .env
```

Revisa `frontend/.env`. La URL predeterminada de la API es:

``` dotenv
VITE_API_BASE_URL=http://localhost:8000/api
```

Las variables con prefijo `VITE_` se exponen al navegador. Nunca guardes
contraseñas, claves privadas ni otros secretos en el entorno del
frontend.

## Cómo ejecutar CertificAI

Para desarrollo, ejecuta backend y frontend en **dos terminales
independientes** y mantenlas abiertas mientras uses la aplicación.

### 1. Aplicar las migraciones

En la terminal del backend, con el entorno virtual activado y ubicado en
`backend/`:

``` powershell
alembic upgrade head
```

Esto crea o actualiza las tablas. La migración inicial también registra
los roles `user` y `admin`.

### 2. Iniciar el backend

Desde `backend/`:

``` powershell
uvicorn app.main:app --reload
```

Direcciones predeterminadas:

-   API: <http://localhost:8000>
-   Swagger: <http://localhost:8000/docs>
-   ReDoc: <http://localhost:8000/redoc>
-   Estado de la API: <http://localhost:8000/api/health>

La respuesta esperada del endpoint de salud es:

``` json
{"status": "ok"}
```

### 3. Iniciar el frontend

En la segunda terminal, desde `frontend/`:

``` powershell
npm run dev
```

Abre <http://localhost:5173> en el navegador. Vite mostrará la dirección
local al iniciar el servidor.

### 4. Detener los servidores

En cada terminal, presiona `Ctrl + C`.

## Variables de entorno

Los secretos y la configuración criptográfica del backend se leen desde
variables de entorno o desde `backend/.env`. No deben incorporarse al
código fuente ni subirse al control de versiones (requisito R18.3).

### Backend (`backend/.env`)

  -----------------------------------------------------------------------------------------------------------------------------------------
  Variable                    Obligatoria       Predeterminado                                                           Descripción
  --------------------------- ----------------- ------------------------------------------------------------------------ ------------------
  `DATABASE_URL`              No                `postgresql+psycopg2://certificai:change-me@localhost:5432/certificai`   URL de conexión a
                                                                                                                         PostgreSQL para
                                                                                                                         SQLAlchemy y
                                                                                                                         Alembic.

  `JWT_SECRET`                **Sí**            Sin valor predeterminado                                                 Secreto largo y
                                                                                                                         aleatorio para
                                                                                                                         firmar tokens JWT.

  `JWT_ALGORITHM`             No                `HS256`                                                                  Algoritmo de firma
                                                                                                                         JWT.

  `JWT_EXPIRE_MINUTES`        No                `60`                                                                     Duración del token
                                                                                                                         de acceso en
                                                                                                                         minutos; debe ser
                                                                                                                         positiva.

  `CA_KEY_PASSPHRASE`         **Sí**            Sin valor predeterminado                                                 Contraseña que
                                                                                                                         protege la clave
                                                                                                                         privada cifrada de
                                                                                                                         la CA.

  `CA_KEY_PATH`               No                `./var/ca_key.pem`                                                       Ruta del archivo
                                                                                                                         de clave privada
                                                                                                                         cifrada de la CA.

  `CA_NAME`                   No                `CertificAI Root CA`                                                     Nombre del sujeto
                                                                                                                         del certificado
                                                                                                                         raíz autofirmado.

  `MAX_UPLOAD_BYTES`          No                `10485760` (10 MiB)                                                      Tamaño máximo de
                                                                                                                         archivos; debe ser
                                                                                                                         positivo.

  `ALLOWED_CONTENT_TYPES`     No                `application/pdf`                                                        Tipos de contenido
                                                                                                                         aceptados,
                                                                                                                         separados por
                                                                                                                         comas.

  `AI_BURST_THRESHOLD`        No                `5`                                                                      Número de
                                                                                                                         solicitudes
                                                                                                                         recientes que
                                                                                                                         constituye una
                                                                                                                         ráfaga dentro de
                                                                                                                         la ventana. Debe
                                                                                                                         ser positivo.

  `AI_BURST_WINDOW_MINUTES`   No                `10`                                                                     Duración de la
                                                                                                                         ventana de
                                                                                                                         detección de
                                                                                                                         ráfagas en
                                                                                                                         minutos. Debe ser
                                                                                                                         positiva.

  `AI_MODEL_PATH`             No                `./var/ai_model.joblib`                                                  Ruta donde se
                                                                                                                         persiste el modelo
                                                                                                                         IsolationForest.

  `CORS_ORIGINS`              No                `http://localhost:5173`                                                  Orígenes
                                                                                                                         permitidos para
                                                                                                                         CORS, separados
                                                                                                                         por comas.
  -----------------------------------------------------------------------------------------------------------------------------------------

`JWT_SECRET` y `CA_KEY_PASSPHRASE` no tienen valores predeterminados
intencionalmente. La aplicación debe fallar al iniciar si no se
configuran, en lugar de utilizar secretos conocidos.

### Frontend (`frontend/.env`)

  ---------------------------------------------------------------------------------------
  Variable              Obligatoria       Predeterminado                Descripción
  --------------------- ----------------- ----------------------------- -----------------
  `VITE_API_BASE_URL`   No                `http://localhost:8000/api`   URL base de la
                                                                        API. Las
                                                                        variables `VITE_`
                                                                        se exponen al
                                                                        navegador; no
                                                                        deben contener
                                                                        secretos.

  ---------------------------------------------------------------------------------------

## Migraciones de base de datos

Alembic obtiene la URL desde la configuración de la aplicación; las
credenciales no se guardan en `alembic.ini`. Ejecuta los comandos desde
`backend/` con el entorno virtual activo.

Aplicar las migraciones:

``` powershell
alembic upgrade head
```

Crear una migración después de modificar los modelos ORM:

``` powershell
alembic revision --autogenerate -m "descripcion_del_cambio"
alembic upgrade head
```

## Ejecución de pruebas

### Backend (pytest e Hypothesis)

Desde `backend/`, con el entorno virtual activado y las dependencias de
desarrollo instaladas:

``` powershell
python -m pytest
```

Para obtener más detalle:

``` powershell
python -m pytest -v
```

Para ejecutar un archivo específico:

``` powershell
python -m pytest tests/test_ai_scoring_issuance_and_alerts_endpoints.py -v
```

Las pruebas de propiedades usan Hypothesis para evaluar múltiples casos;
las pruebas de integración ejercitan la API de extremo a extremo.

### Frontend (Vitest y React Testing Library)

Desde `frontend/`:

``` powershell
npm run test
npm run test:watch
```

### Compilar y previsualizar el frontend

``` powershell
npm run build
npm run preview
```

## Endpoints útiles

  ------------------------------------------------------------------------
  Recurso                 Ruta                     Descripción
  ----------------------- ------------------------ -----------------------
  Estado de la API        `GET /api/health`        Comprueba que el
                                                   backend esté
                                                   disponible.

  Certificado raíz        `GET /api/ca/root.pem`   Obtiene el certificado
                                                   público de la CA raíz.

  Lista de revocación     `GET /api/crl.pem`       Obtiene la CRL
                                                   publicada.

  Alertas de IA           `GET /api/ai/alerts`     Consulta alertas;
                                                   requiere permisos de
                                                   administrador.

  Swagger                 `/docs`                  Documentación
                                                   interactiva de los
                                                   endpoints.

  ReDoc                   `/redoc`                 Documentación
                                                   alternativa de la API.
  ------------------------------------------------------------------------

## Seguridad y buenas prácticas

-   No subas archivos `.env` al repositorio.
-   No compartas `JWT_SECRET`, `CA_KEY_PASSPHRASE` ni la clave privada
    de la CA.
-   No subas claves privadas, archivos de credenciales ni bases de datos
    locales.
-   Las claves privadas de los usuarios se generan en memoria, se cifran
    para su descarga y no se guardan en la base de datos.
-   La clave privada de la CA permanece cifrada en el servidor.
-   No guardes secretos en variables del frontend con prefijo `VITE_`.
-   Para un despliegue real, utiliza HTTPS, secretos robustos y una
    configuración CORS limitada a los dominios autorizados.

## Especificación del proyecto

El proyecto se basa en la especificación ubicada en
`.kiro/specs/certificai/`:

-   `requirements.md`: requisitos y criterios de aceptación.
-   `design.md`: diseño y arquitectura.
-   `tasks.md`: tareas de implementación.

Los identificadores de requisitos, como `R18.3`, hacen referencia a esa
especificación.
