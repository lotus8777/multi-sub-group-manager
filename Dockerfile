FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY MultiSubManager.slnx ./
COPY MultiSubManager/MultiSubManager.csproj MultiSubManager/
RUN dotnet restore MultiSubManager/MultiSubManager.csproj
COPY MultiSubManager/ MultiSubManager/
RUN dotnet publish MultiSubManager/MultiSubManager.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /data \
    && chown -R app:app /app /data

COPY --from=build --chown=app:app /app/publish .

ENV ASPNETCORE_URLS=http://0.0.0.0:8088 \
    PANEL_DATA_DIR=/data

EXPOSE 8088
VOLUME ["/data"]

USER app
ENTRYPOINT ["dotnet", "MultiSubManager.dll"]
