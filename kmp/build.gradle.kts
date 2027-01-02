plugins {
    kotlin("multiplatform") version "2.5.0"
    `maven-publish`
}

group = "cc.ace-base"
version = providers.gradleProperty("version").get()

repositories { mavenCentral() }

kotlin {
    jvmToolchain(17)
    jvm()

    sourceSets {
        commonMain {
            kotlin.srcDir("shared/src/commonMain/kotlin")
            dependencies { implementation(kotlin("stdlib")) }
        }
        commonTest.dependencies { implementation(kotlin("test")) }
        jvmMain {
            kotlin.srcDir("jvm/src/jvmMain/kotlin")
        }
        jvmTest {
            kotlin.srcDir("jvm/src/jvmTest/kotlin")
            dependencies { implementation(kotlin("test")) }
        }
    }
}

val jvmTestCompilation = kotlin.targets.getByName("jvm").compilations.getByName("test")
val protocolTest by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Run the shared KMP protocol harness on the JVM target."
    dependsOn(jvmTestCompilation.compileTaskProvider)
    classpath = jvmTestCompilation.output.allOutputs + configurations.getByName("jvmTestRuntimeClasspath")
    mainClass.set("cc.acebase.aceid.ProtocolTest")
}
tasks.check { dependsOn(protocolTest) }

// The executable harness is dependency-free and does not use JUnit. Gradle 9
// otherwise fails `check` when test sources exist but no JUnit tests are found.
tasks.withType<org.gradle.api.tasks.testing.AbstractTestTask>().configureEach {
    failOnNoDiscoveredTests.set(false)
}

publishing {
    publications {
        withType<MavenPublication>().configureEach {
            pom {
                name.set("Ace ID KMP SDK")
                description.set("Multiplatform OpenID Connect client with PKCE, DPoP and secure storage")
                url.set("https://github.com/tab-gl/aid-sdk")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
            }
        }
    }
}
