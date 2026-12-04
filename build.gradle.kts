import org.springframework.boot.gradle.plugin.SpringBootPlugin

plugins {
    java
    id("org.springframework.boot") version "4.2.0"
}

group = "io.opentooling"
version = "0.1.0"
description = "Runs Gremlin chaos experiments declared as GremlinExperiment objects, limited to the namespaces the team that created them may use."

repositories {
    mavenCentral()
}

val fabric8Version = "8.0.0"

// fabric8 8.0.0 is built against Jackson 3.2; Spring Boot 4.2.0 manages 3.1. Jackson 3.2 needs
// jackson-annotations 2.22 (JsonApplyView is new there), and Spring Boot's Jackson 2 BOM manages
// it at 2.21. Pinned in every configuration, test suites included: an older jackson-annotations
// fails at runtime with NoClassDefFoundError: com/fasterxml/jackson/annotation/JsonApplyView.
val jackson3Version = "3.2.3"
val jacksonAnnotationsVersion = "2.22"
configurations.configureEach {
    resolutionStrategy.eachDependency {
        when {
            requested.group.startsWith("tools.jackson") && requested.name != "jackson-annotations" ->
                useVersion(jackson3Version)
            requested.group == "com.fasterxml.jackson.core" && requested.name == "jackson-annotations" ->
                useVersion(jacksonAnnotationsVersion)
        }
    }
}

dependencies {
    implementation(platform(SpringBootPlugin.BOM_COORDINATES))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-actuator")

    // The Kubernetes client on the JDK's HTTP client, so no Vert.x or Netty versions to align with
    // Spring Boot's.
    implementation("io.fabric8:kubernetes-client:$fabric8Version") {
        exclude(group = "io.fabric8", module = "kubernetes-httpclient-vertx-5")
    }
    implementation("io.fabric8:kubernetes-httpclient-jdk:$fabric8Version")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 21
    options.compilerArgs.add("-Xlint:all,-serial,-processing")
}
tasks.named<JavaCompile>("compileJava") {
    options.compilerArgs.add("-Werror")
}

testing {
    suites {
        val test by getting(JvmTestSuite::class) {
            useJUnitJupiter()
            targets.all {
                testTask.configure {
                    // Proxy Basic auth on CONNECT, as the chart enables it for the operator
                    // (GremlinThroughProxyTest).
                    systemProperty("jdk.http.auth.tunneling.disabledSchemes", "")
                }
            }
        }

        // Against fabric8's in-process mock API server (CRUD mode): the Kubernetes layer and the
        // controller loop, no Docker needed. Part of `check`.
        register<JvmTestSuite>("integrationTest") {
            useJUnitJupiter()
            dependencies {
                implementation(project())
                implementation(platform(SpringBootPlugin.BOM_COORDINATES))
                implementation("io.fabric8:kubernetes-client:$fabric8Version")
                implementation("io.fabric8:kubernetes-server-mock:$fabric8Version")
                runtimeOnly("org.junit.platform:junit-platform-launcher")
            }
            targets.all {
                testTask.configure {
                    shouldRunAfter(test)
                    systemProperty("chaos.repoDir", rootDir.absolutePath)
                }
            }
        }

        // Against a real API server (k3s in Docker, through Testcontainers): CRD validation, real
        // RBAC, the full lifecycle. Needs Docker, so not part of `check`; CI runs it.
        register<JvmTestSuite>("k3sTest") {
            useJUnitJupiter()
            dependencies {
                implementation(project())
                implementation(platform(SpringBootPlugin.BOM_COORDINATES))
                implementation("io.fabric8:kubernetes-client:$fabric8Version") {
                    exclude(group = "io.fabric8", module = "kubernetes-httpclient-vertx-5")
                }
                implementation("io.fabric8:kubernetes-httpclient-jdk:$fabric8Version")
                implementation("org.testcontainers:testcontainers-k3s")
                runtimeOnly("org.junit.platform:junit-platform-launcher")
            }
            targets.all {
                testTask.configure {
                    shouldRunAfter(test)
                    systemProperty("chaos.repoDir", rootDir.absolutePath)
                    systemProperty("chaos.k3sImage", providers.gradleProperty("k3sImage").getOrElse("rancher/k3s:v1.37.2-k3s1"))
                }
            }
        }
    }
}

tasks.named("check") {
    dependsOn(testing.suites.named("integrationTest"))
}

tasks.withType<Test>().configureEach {
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
    // One line per suite, so CI logs show how many tests ran, not only that the task passed.
    val suite = name
    addTestListener(object : TestListener {
        override fun beforeSuite(descriptor: TestDescriptor) {}
        override fun beforeTest(descriptor: TestDescriptor) {}
        override fun afterTest(descriptor: TestDescriptor, result: TestResult) {}
        override fun afterSuite(descriptor: TestDescriptor, result: TestResult) {
            if (descriptor.parent == null) {
                println("$suite: ${result.testCount} tests, ${result.successfulTestCount} passed, " +
                    "${result.failedTestCount} failed, ${result.skippedTestCount} skipped")
            }
        }
    })
}

// The runnable jar is build/libs/chaos-operator.jar. The plain jar (…-plain.jar) is what the test
// suites put on their classpath.
tasks.named<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
    archiveFileName = "chaos-operator.jar"
}
