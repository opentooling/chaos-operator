# Built with Maven, run on distroless Java: no shell, no package manager. Runs as any UID, which
# is what OpenShift's restricted-v2 SCC assigns.
FROM docker.io/library/maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src src
RUN mvn -B -q package -DskipTests \
 && java -Djarmode=tools -jar target/chaos-operator.jar extract --layers --launcher --destination /out

FROM gcr.io/distroless/java21-debian12:nonroot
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
