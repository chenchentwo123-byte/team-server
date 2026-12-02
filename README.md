# 团队工作日志

一个局域网里共用的日报。每个人写自己的，所有人按固定顺序看到今天谁写了、谁没写，管理员把一周收成一份周报并导出。

拿到手之后两条命令就能跑起来。需要 Docker。

![全员页](screenshot-board.png)

![管理页](screenshot-admin.png)

## 启动

```bash
cp .env.example .env
```

打开 `.env`，改两个密码：`POSTGRES_PASSWORD` 是数据库密码，`ADMIN_PASS` 是第一个管理员的密码，至少 8 位。

```bash
docker compose up -d --build
```

第一次会拉镜像、建库、创建管理员，需要几分钟。完成后用浏览器打开 `http://这台机器的IP:8876/`。

看日志：

```bash
docker compose logs -f app
```

停止：

```bash
docker compose down
```

数据在两个 Docker volume 里（`pgdata`、`redisdata`），`docker compose down` 不会删它们。要连数据一起清掉才用 `docker compose down -v`。

## 这是明文 HTTP

只在可信的局域网里用，不要把 8876 端口暴露到公网。同网段的人可以截到登录会话。

如果前面套了 HTTPS 反向代理，把 `.env` 里的 `BEHIND_HTTPS` 设为 `1`，浏览器才会在加密连接上带登录 cookie。

## 账号

第一个管理员由 `.env` 里的 `ADMIN_NAME` 和 `ADMIN_PASS` 决定，只在数据库还没有账号时创建一次。之后加人在网页的「管理」页，不需要再动服务器。

成员能写自己的、看所有人的、生成周报，只能删自己的。管理员还能删任何人的记录、调整人员顺序、管理事项关键词、添加账号、导出。

## 功能

- **全员**：今天每个人的记录按管理员定的顺序排开，没写的人留一个空位。
- **周报**：选日期范围，按事项分组，每个事项下按人列出，末尾附没写记录的名单。
- **导出**：只对管理员开放，导出的是所选日期范围，zip 里是按人按天的 Markdown 加一份周报。
- **事项**：关键词由管理员维护，记录里出现关键词就归到对应事项。

## 里面是什么

| 服务 | 作用 |
|---|---|
| app | 网页和接口，FastAPI |
| db | PostgreSQL，存账号、记录、事项 |
| redis | 存登录会话。重启 app 不会把所有人踢下线 |

登录失败 10 分钟内超过 8 次会暂时锁定。密码至少 8 位。会话 cookie 带 `HttpOnly` 和 `SameSite`。

## English

A shared daily journal for a small team on one local network. Everyone writes
their own, everyone sees who has and hasn't written today, and an admin rolls
the week into one report and exports it.

```bash
git clone https://github.com/chenchentwo123-byte/team-server.git
cd team-server
cp .env.example .env
docker compose up -d --build
```

Set the two passwords in `.env` first. Then open `http://<this-machine>:8876/`.
The first admin comes from `ADMIN_NAME` and `ADMIN_PASS`; add more people from
the web UI after that.

Plain HTTP. Run it only on a network you trust, never exposed to the internet.

Three containers: the app (FastAPI), PostgreSQL for records and accounts, and
Redis for sessions, so restarting the app does not log everyone out. Data lives
in Docker volumes and survives `docker compose down`.

Licensed under the [MIT License](LICENSE). The single-user offline edition is
[worklog](https://github.com/chenchentwo123-byte/worklog).
