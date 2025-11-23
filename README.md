# Bóveda de Secretos Corporativos - Evaluación U2

## Descripción
Aplicación segura para el almacenamiento de secretos industriales, implementando 4 pilares de seguridad criptográfica.

## Integrantes del Equipo 6
- Diego Tristan Limón Hernandez
- Damian Anwar Mata Nevarez
- Luis Felipe Monte Velazquez
- Angel Gabriel Paredes Aviles

## Arquitectura y Stack Tecnológico
- **Frontend**: HTML5, TailwindCSS, Vanilla JS (Web Crypto API).
- **Backend**: Node.js, Express.
- **Base de Datos**: SQLite (En memoria para demo, cifrada).
- **Criptografía**: 
  - `bcrypt` para contraseñas.
  - `AES-256-GCM` para cifrado simétrico (Datos en reposo y transporte).
  - `RSA-OAEP` (2048 bits) para intercambio de llaves.
  - `RSASSA-PKCS1-v1_5` para firmas digitales.

## 1. Login Seguro (Autenticación)
- Las contraseñas se almacenan utilizando **bcrypt** con un salt round de 10.
- Nunca se guardan en texto plano.
- Se puede verificar en la terminal del servidor al registrar un usuario, donde se imprime el hash generado.

## 2. Datos en Reposo (Cifrado Simétrico)
- Los campos `title` y `content` de los secretos se cifran antes de guardarse en la base de datos.
- **Algoritmo**: AES-256-GCM.
- **Gestión de Llaves**: 
  - Se utiliza una `DB_MASTER_KEY` (32 bytes) generada aleatoriamente al inicio del servidor.
  - Cada registro tiene su propio **IV (Vector de Inicialización)** de 12 bytes único.
  - Se utiliza GCM (Galois/Counter Mode) para garantizar confidencialidad e integridad.

## 3. Autenticidad y No Repudio (Firma Asimétrica)
- Cada usuario genera un par de llaves RSA (Pública/Privada) en su navegador al entrar.
- Al enviar un secreto, el cliente **firma** el contenido (Título + Contenido) con su llave Privada.
- El servidor verifica la firma con la llave Pública del usuario almacenada en el registro.
- Esto garantiza que solo el usuario legítimo pudo haber creado ese secreto.

## 4. Defensa en Profundidad (Comunicación Híbrida)
Implementamos un flujo de **Sobre Digital** para proteger los datos en tránsito, independiente de HTTPS.

### Flujo Implementado:
1. **Cliente**:
   - Genera una llave simétrica efímera (AES-256).
   - Cifra los datos del secreto con esta llave AES.
   - Cifra la llave AES con la **Llave Pública del Servidor** (RSA).
   - Envía todo al servidor.

2. **Servidor**:
   - Recibe el paquete.
   - Descifra la llave AES usando su **Llave Privada** (que nunca sale del servidor).
   - Usa la llave AES recuperada para descifrar los datos del secreto.
   - Verifica la firma y almacena en la BD.

## Cómo Ejecutar
1. Instalar dependencias:
   ```bash
   npm install
   ```
2. Iniciar servidor:
   ```bash
   node server.js
   ```
3. Abrir navegador en `http://localhost:3000`.

## Demostración
Observar la terminal del servidor (`node server.js`) para ver los logs en tiempo real de:
- Hash de contraseñas al registrarse.
- Desempaquetado del Sobre Digital (Llave AES descifrada).
- Verificación de firma exitosa.
- Cifrado final para base de datos.
