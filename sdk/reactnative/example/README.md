# idpass React Native örneği

Bu örnek uygulama idpass ile giriş yapar.
Giriş sayfası telefonun tarayıcısında açılır.
Telefon bu sırada uygulamayı kapatabilir.
Tarayıcı uygulamayı dönüş adresiyle yeniden açar.
Uygulama açılınca girişi bitirir.

Giriş 10 dakika içinde bitmezse uygulama oturum açmaz.
Bu durumda ekranda "Giriş isteğinin süresi doldu" yazar.

## Dosyalar

- `idpass.mjs` giriş işini yapar. Ekran kodu içermez.
- `App.js` giriş sonucunu ekranda gösterir.
- `index.js` uygulamayı React Native'e tanıtır.
- `metro.config.js` paketin `.mjs` dosyalarını okur.

## Temiz projede kurun

Bu klasör yalnız JavaScript dosyalarını içerir.
iOS ve Android klasörlerini React Native aracı üretir.

1. Yeni bir React Native 0.89 projesi açın.

   ```sh
   npx @react-native-community/cli@21.1.2 init IdpassExample --version 0.89.1
   ```

2. Bu klasördeki dosyaları yeni projeye kopyalayın.
3. idpass paketini depo kökünde paketleyin.

   ```sh
   npm pack
   ```

4. Yeni projenin `package.json` dosyasını açın.
5. `@atonota/idpass` değerine paket dosyasının yolunu yazın.

   Örnek: `"@atonota/idpass": "file:../atonota-idpass-0.1.0.tgz"`

6. Paketleri kurun.

   ```sh
   npm install --legacy-peer-deps
   ```

   `react-native-quick-crypto` paketi Expo'yu isteğe bağlı ister.
   Bu seçenek Expo'nun kurulmasını önler.

## Deneme ayarlarını yazın

1. `App.js` dosyasındaki `config` değerlerini değiştirin.
2. `issuer` alanına deneme alanınızın adresini yazın.
3. `clientId` alanına Keycloak istemcisinin adını yazın.
4. `redirectUri` alanına uygulamanın dönüş adresini yazın.

Keycloak istemcisi herkese açık olmalıdır.
İstemcide PKCE S256 koruması açık olmalıdır.
Dönüş adresi yalnız `redirectUri` değeri olmalıdır.

Gerçek müşteri hesabı kullanmayın.
Her denemede ayrı bir deneme hesabı kullanın.

## Dönüş adresini telefona tanıtın

Örnek dönüş adresi `com.example.idpass:/callback` şeklindedir.

iOS için `ios/IdpassExample/Info.plist` dosyasına şu kaydı ekleyin:

```xml
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLSchemes</key>
    <array>
      <string>com.example.idpass</string>
    </array>
  </dict>
</array>
```

Android için `android/app/src/main/AndroidManifest.xml` dosyasını açın.
Ana etkinliğe şu kaydı ekleyin:

```xml
<intent-filter>
  <action android:name="android.intent.action.VIEW" />
  <category android:name="android.intent.category.DEFAULT" />
  <category android:name="android.intent.category.BROWSABLE" />
  <data android:scheme="com.example.idpass" />
</intent-filter>
```

## Uygulamayı çalıştırın

```sh
npm run ios
npm run android
```

## Kapalı uygulamayı deneyin

1. Uygulamada "Giriş yap" düğmesine basın.
2. Tarayıcı açılınca uygulamayı telefondan kapatın.
3. Deneme hesabıyla giriş yapın.
4. Tarayıcı uygulamayı açar.

Beklenen sonuç şudur: Ekranda "Giriş yapıldı" yazar.

## Süresi geçmiş dönüşü deneyin

1. "Giriş yap" düğmesine basın.
2. Uygulamayı kapatın.
3. 10 dakikadan uzun bekleyin.
4. Deneme hesabıyla giriş yapın.

Beklenen sonuç şudur: Uygulama oturum açmaz.
Ekranda "Giriş isteğinin süresi doldu" yazar.

## Otomatik testler

Depo kökünde şu komutu çalıştırın:

```sh
node --test tests/id-p311.test.mjs
```

Test örneği paketlenmiş idpass paketiyle temiz bir klasörde çalıştırır.
Bu test telefonu benzetimle temsil eder.
Benzetim gerçek telefon denemesinin yerine geçmez.
