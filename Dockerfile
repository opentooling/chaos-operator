# Built with Gradle, run on distroless Java: no shell, no package manager. Runs as any UID, which
# is what OpenShift's restricted-v2 SCC assigns.
FROM docker.io/library/eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle gradle
# Gradle and the dependencies in their own layer, so a code change doesn't fetch them again.
RUN ./gradlew --no-daemon -q dependencies --configuration runtimeClasspath > /dev/null
COPY src/main src/main
RUN ./gradlew --no-daemon -q bootJar \
 && java -Djarmode=tools -jar build/libs/chaos-operator.jar extract --layers --launcher --destination /out

FROM gcr.io/distroless/java21-debian13:nonroot
ARG VERSION=dev
ENV CHAOS_OPERATOR_VERSION=$VERSION
WORKDIR /app
# Dependencies first, so a code change only rebuilds the last layer.
COPY --from=build /out/dependencies/ ./
COPY --from=build /out/spring-boot-loader/ ./
COPY --from=build /out/snapshot-dependencies/ ./
COPY --from=build /out/application/ ./
USER 65532:65532
EXPOSE 9443 8081
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
