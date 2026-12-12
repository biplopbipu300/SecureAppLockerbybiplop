# SecureAppLocker Relay — build from the repo root:
#   docker build -f SecureAppLocker.Relay/Dockerfile -t secureapplocker-relay .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY SecureAppLocker.Protocol/ SecureAppLocker.Protocol/
COPY SecureAppLocker.Relay/ SecureAppLocker.Relay/
COPY Directory.Build.props .
RUN dotnet publish SecureAppLocker.Relay/SecureAppLocker.Relay.csproj \
      -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish .
# Persistent state (accounts, devices, audit, signing key) lives in
# /data — mount a volume there and back it up. See docs/RELAY-DEPLOY.md.
ENV ASPNETCORE_URLS=http://+:8080 \
    RELAY_DATA_DIR=/data
RUN mkdir -p /data && chown app:app /data
USER app
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["dotnet", "SecureAppLocker.Relay.dll"]
