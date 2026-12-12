import groovy.json.JsonSlurper

plugins {
    id("com.android.application")
}

// O google-services.json do projeto Firebase, lido aqui em vez do plugin da Google: dá os mesmos
// recursos de que o Firebase precisa para arrancar sozinho. Sem ele a app compila e fica sem avisos.
val firebase: Map<String, String> = file("google-services.json").takeIf { it.exists() }?.let { f ->
    @Suppress("UNCHECKED_CAST")
    val json = JsonSlurper().parse(f) as Map<String, Any?>
    @Suppress("UNCHECKED_CAST")
    val projeto = json["project_info"] as Map<String, Any?>
    @Suppress("UNCHECKED_CAST")
    val cliente = (json["client"] as List<Map<String, Any?>>).first { c ->
        val info = c["client_info"] as Map<String, Any?>
        (info["android_client_info"] as Map<String, Any?>)["package_name"] == "org.ferrao.passarchy"
    }
    @Suppress("UNCHECKED_CAST")
    mapOf(
        "google_app_id" to (cliente["client_info"] as Map<String, Any?>)["mobilesdk_app_id"] as String,
        "gcm_defaultSenderId" to projeto["project_number"] as String,
        "google_api_key" to (cliente["api_key"] as List<Map<String, Any?>>).first()["current_key"] as String,
        "project_id" to projeto["project_id"] as String,
    )
} ?: emptyMap()

android {
    namespace = "org.ferrao.passarchy"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.ferrao.passarchy"
        minSdk = 34
        targetSdk = 37
        // No GitHub Actions, o número da compilação: as versões instaladas sobem sempre.
        versionCode = System.getenv("GITHUB_RUN_NUMBER")?.toInt() ?: 1
        versionName = "0.1"
        firebase.forEach { (nome, valor) -> resValue("string", nome, valor) }
    }

    // A chave da versão release só existe nos segredos do repositório no GitHub: a compilação de lá
    // escreve-a num ficheiro temporário e passa-o por PASSARCHY_KEYSTORE. Aqui, sem ela, só há a
    // versão de depuração, que não se instala por cima da release.
    signingConfigs {
        create("release") {
            System.getenv("PASSARCHY_KEYSTORE")?.let { caminho ->
                storeFile = file(caminho)
                storePassword = System.getenv("PASSARCHY_KEYSTORE_SENHA")
                keyAlias = "passarchy"
                keyPassword = System.getenv("PASSARCHY_KEYSTORE_SENHA")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
        }
    }

    buildFeatures {
        resValues = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}

dependencies {
    implementation(platform("com.google.firebase:firebase-bom:35.2.0"))
    implementation("com.google.firebase:firebase-messaging")
    // Fornecedor de passkeys do Gestor de Credenciais do Android.
    implementation("androidx.credentials:credentials:1.6.0")
    // Leitor de QR dentro da app: o papel de recuperação não passa por mais nenhuma app.
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
