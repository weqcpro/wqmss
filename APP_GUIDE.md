# Guía para convertir WQMSS en APK, Google Play y App Store

Tu app ya incluye los requisitos base de instalación y tiendas:
- Iconos PNG `192×192`, `512×512`, `512×512 maskable` y `apple-touch-icon.png` (`180×180`)
- `manifest.json` completo con accesos directos y Service Worker (`sw.js`)
- Página pública de Política de Privacidad en `https://wqmss.onrender.com/privacy`
- Botón **Eliminar mi cuenta** dentro de **Mi perfil**
- Herramientas de **Bloquear** y **Reportar** usuarios

## 1. Generar un APK gratis para Android (PWABuilder)
1. Entra en https://www.pwabuilder.com
2. Escribe `https://wqmss.onrender.com` y pulsa **Start**.
3. Revisa la puntuación PWA (debería detectar iconos, manifest y service worker).
4. Pulsa **Package for stores → Android → Generate**.
5. Descarga el archivo `.zip` que incluye el **APK** (para instalar directo en tu celular) y el **AAB** (para subir a Google Play).

## 2. Publicar en Google Play Store (Android)
1. Crea tu cuenta de **Google Play Console** (pago único de \$25 USD).
2. Crea una nueva app y sube el archivo **AAB** generado con PWABuilder o Capacitor.
3. En la ficha de la tienda, usa como política de privacidad: `https://wqmss.onrender.com/privacy`.
4. Indica que la app permite eliminar la cuenta desde **Mi perfil → Eliminar mi cuenta**.

## 3. Publicar en Apple App Store (iPhone)
Para iOS se recomienda **Capacitor** (envuelve la app con funciones nativas como cámara/notificaciones):
```bash
npm init -y
npm install @capacitor/core @capacitor/cli @capacitor/ios @capacitor/android
npx cap init WQMSS com.weqcpro.wqmss --web-dir=.
```
En `capacitor.config.json`, configura `server.url` apuntando a `https://wqmss.onrender.com` para usar tu backend en vivo, añade iOS (`npx cap add ios`) y compila desde **Xcode** en Mac con una cuenta de **Apple Developer Program** (\$99 USD/año).
