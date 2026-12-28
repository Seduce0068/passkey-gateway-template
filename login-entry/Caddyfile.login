{
	# 設定変更は `caddy reload`（scripts/gate-reload.sh）で反映する。
	# TCP ではなくコンテナ内 tmpfs の unix socket に限定し、外部からは触れない。
	# これにより Caddyfile 修正のたびにコンテナを作り直す必要がなくなる
	# （作り直しの数秒間は 14443/14445/14446 が接続拒否になり Cloudflare 502 になる）。
	admin unix//tmp/caddy-admin.sock
	auto_https off
	persist_config off
	servers {
		protocols h1
		# Cloudflare が付ける実クライアント IP を信頼する（loopback からのみ受ける）
		trusted_proxies static 127.0.0.1/32
		client_ip_headers CF-Connecting-IP
	}
}

# :14443 の入口（id.example.invalid）。Cloudflare Tunnel が TLS を終端する。
# Pocket ID 本体（127.0.0.1:14111）へ転送する。
:14443 {
	bind 127.0.0.1
	route {
	header {
		Cache-Control "no-store"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "no-referrer"
		Strict-Transport-Security "max-age=15552000; includeSubDomains"
		-Via
	}

	@wrong_host not host {$ID_HOST:invalid.invalid}
	handle @wrong_host {
		header Content-Type "text/html; charset=utf-8"
		respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>このURLでは開けません / Invalid host</title></head><body><h1>このURLでは開けません</h1><p>正しいURLは <a href=https://{$ID_HOST:invalid.invalid}/>https://{$ID_HOST:invalid.invalid}/</a> です。</p><p lang=en>Invalid host. Please open https://{$ID_HOST:invalid.invalid}/</p></body></html>" 400
	}

	@stale_asset path /_assets/* /_app/immutable/*.*.map
	respond @stale_asset "stale asset" 404
	

	# 初回管理者作成は完了済み。露出した /setup を閉じる（必要時は一時的に外す）。
	@setup_blocked path /setup /setup/*
	respond @setup_blocked "not found" 404

	# それ以外は Pocket ID 本体
	reverse_proxy 127.0.0.1:14111 {
				transport http {
					dial_timeout 5s
					response_header_timeout 30s
				}
		# 下流の再起動（数秒）を 502 にせず待つ
		lb_try_duration 15s
		lb_try_interval 250ms
		header_up Host {host}
		header_up X-Forwarded-Proto https
		header_up X-Real-IP {client_ip}
		# クライアント指定のXFFは反射せず、Cloudflare の CF-Connecting-IP から
		# 解決した実クライアント IP を渡す（Pocket ID の監査ログ/レート制限用）。
		header_up X-Forwarded-For {client_ip}
	}
	}

	handle_errors {
		@unavail expression {http.error.status_code} >= 502
		handle @unavail {
			header Content-Type "text/html; charset=utf-8"
			respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>一時的な障害 / Temporary error</title></head><body><h1>一時的な障害が発生しています</h1><p lang=en>Temporary error. Please reload in a moment.</p><p><a href=/>再読み込み / Retry</a></p></body></html>" 502
		}
	}
}

# :14445 の入口（app.example.invalid / search.example.invalid）。Cloudflare Tunnel が TLS を終端する。
# パスキーゲート（127.0.0.1:18889 / 127.0.0.1:18891）および oauth2-proxy（127.0.0.1:14181）へ振り分ける。
:14445 {
	bind 127.0.0.1
	route {
	header {
		Cache-Control "no-store"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "no-referrer"
		Strict-Transport-Security "max-age=15552000; includeSubDomains"
		-Via
	}

	@wrong_host_agent not host {$PUBLIC_HOST:invalid.invalid} {$SEARCH_HOST:search.invalid} {$TERM_HOST:term.invalid}
	handle @wrong_host_agent {
		header Content-Type "text/html; charset=utf-8"
		respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>このURLでは開けません / Invalid host</title></head><body><h1>このURLでは開けません</h1><p>正しいURLは <a href=https://{$PUBLIC_HOST:invalid.invalid}/>https://{$PUBLIC_HOST:invalid.invalid}/</a> です。</p><p lang=en>Invalid host. Please open https://{$PUBLIC_HOST:invalid.invalid}/</p></body></html>" 400
	}

	

	# 他サイトの <img> 等から強制ログアウトされないよう cross-site を拒否。
	# PWA のコールド起動は GET/HEAD のシェル資産だけを cross-site 例外にする。
	# cross-site の非安全メソッドは navigate/document でも拒否する（CSRF 対策）。
	@cross_site_unsafe_method expression {http.request.header.Sec-Fetch-Site} == "cross-site" && {http.request.method} != "GET" && {http.request.method} != "HEAD"
	handle @cross_site_unsafe_method {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}
	@cross_logout {
		expression {http.request.header.Sec-Fetch-Site} == "cross-site" && (({http.request.method} != "GET" && {http.request.method} != "HEAD") || ({http.request.header.Sec-Fetch-Dest} != "document" && {http.request.header.Sec-Fetch-Mode} != "navigate"))
		not path /favicon.ico /favicon.svg /sw.js /manifest.webmanifest /dsh-mobile-maxxing.webmanifest /icon-192.png /icon-512.png /icon-maskable-512.png /apple-touch-icon.png /pwa/icon-192.png /pwa/icon-512.png /pwa/apple-touch-icon.png /jobs /jobs/ /jobs/manifest.webmanifest /jobs/sw.js /jobs/icon-192.png /jobs/icon-512.png /icon.svg
	}
	handle @cross_logout {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}

	# 非安全メソッドと WebSocket の Upgrade GET は Origin が付く場合、
	# リクエスト Host と一致する https://<host> のみ許可し、他サイト Origin を拒否する。
	@bad_origin expression (({http.request.method} != "GET" && {http.request.method} != "HEAD") || ({http.request.method} == "GET" && {http.request.header.Upgrade} != "")) && {http.request.header.Origin} != "" && {http.request.header.Origin} != ("https://" + {http.request.host})
	handle @bad_origin {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}

	# ログアウト: まずゲート Cookie を消し、その後に IdP のセッションを終了する
	handle /logged-out {
		header Content-Type "text/html; charset=utf-8"
		respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>ログアウトしました / Signed out</title></head><body><h1>ログアウトしました</h1><p>ご利用ありがとうございました。 <a href=/>再度ログイン</a></p><p lang=en>You have been signed out.</p></body></html>" 200
	}

	handle /logout {
		redir https://{hostport}/oauth2/sign_out?rd=https://{hostport}/after-logout 302
	}
	handle /after-logout {
		redir https://{$ID_HOST:invalid.invalid}/api/oidc/end-session?post_logout_redirect_uri=https://{hostport}/ 302
	}

	handle /oauth2/* {
		reverse_proxy 127.0.0.1:14181 {
				transport http {
					dial_timeout 5s
					response_header_timeout 30s
				}
			lb_try_duration 15s
			lb_try_interval 250ms
			header_up X-Real-IP {client_ip}
			header_up X-Forwarded-Proto https
			header_up X-Forwarded-Host {hostport}
			header_up X-Forwarded-Uri {uri}
		}
	}

	# search.example.invalid（RustXNG）は専用ゲートへ。認証は 18891 側で行う。
	@search_host host {$SEARCH_HOST:search.invalid}
	handle @search_host {
		reverse_proxy 127.0.0.1:18891 {
				transport http {
					dial_timeout 5s
					response_header_timeout 30s
				}
			lb_try_duration 15s
			lb_try_interval 250ms
			header_up Host {hostport}
			header_up X-Forwarded-Proto https
		}
	}

	# term.example.invalid（独立 PWA ターミナル）は専用ゲートへ。認証は 18892 側で行う。
	@term_host host {$TERM_HOST:term.invalid}
	handle @term_host {
		reverse_proxy 127.0.0.1:18892 {
				transport http {
					dial_timeout 5s
					response_header_timeout 30s
				}
			lb_try_duration 15s
			lb_try_interval 250ms
			header_up Host {hostport}
			header_up X-Forwarded-Proto https
		}
	}

	handle {
		reverse_proxy 127.0.0.1:18889 {
				transport http {
					dial_timeout 5s
					response_header_timeout 30s
				}
			# ゲート Caddy の再起動中は待つ（即 502 にしない）
			lb_try_duration 15s
			lb_try_interval 250ms
			header_up Host {hostport}
			header_up X-Forwarded-Proto https
		}
	}
	}
	handle_errors {
		@unavail expression {http.error.status_code} >= 502
		handle @unavail {
			header Content-Type "text/html; charset=utf-8"
			respond "<html lang=ja><head><meta charset=utf-8><title>一時的な障害</title></head><body><h1>一時的な障害が発生しています</h1><p>数十秒おいて再読み込みしてください。<br>If this persists, check the gate stack.</p></body></html>" 502
		}
	}
}

# :14446 の入口。opencode の Web UI（127.0.0.1:49374）をパスキーゲートの背後に置く。
:14446 {
	bind 127.0.0.1
	route {
	header {
		Cache-Control "no-store"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "no-referrer"
		Strict-Transport-Security "max-age=15552000; includeSubDomains"
		-Via
	}

	@wrong_host_code not host {$CODE_HOST:invalid.invalid}
	handle @wrong_host_code {
		header Content-Type "text/html; charset=utf-8"
		respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>このURLでは開けません / Invalid host</title></head><body><h1>このURLでは開けません</h1><p>正しいURLは <a href=https://{$CODE_HOST:invalid.invalid}/>https://{$CODE_HOST:invalid.invalid}/</a> です。</p><p lang=en>Invalid host. Please open https://{$CODE_HOST:invalid.invalid}/</p></body></html>" 400
	}

	

	# 他サイトからの強制ログアウトや CSRF を拒否（navigate/document でも非安全メソッドは 403、:14445 と整合）
	@cross_logout expression {http.request.header.Sec-Fetch-Site} == "cross-site" && (({http.request.method} != "GET" && {http.request.method} != "HEAD") || ({http.request.header.Sec-Fetch-Dest} != "document" && {http.request.header.Sec-Fetch-Mode} != "navigate"))
	handle @cross_logout {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}
	# 非安全メソッドと WebSocket の Upgrade GET は Origin が付く場合、
	# リクエスト Host と一致する https://<host> のみ許可し、他サイト Origin を拒否する。
	@bad_origin expression (({http.request.method} != "GET" && {http.request.method} != "HEAD") || ({http.request.method} == "GET" && {http.request.header.Upgrade} != "")) && {http.request.header.Origin} != "" && {http.request.header.Origin} != ("https://" + {http.request.host})
	handle @bad_origin {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}
	handle /logged-out {
		header Content-Type "text/html; charset=utf-8"
		respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>ログアウトしました / Signed out</title></head><body><h1>ログアウトしました</h1><p><a href=/>再度ログイン / Sign in again</a></p><p lang=en>You have been signed out.</p></body></html>" 200
	}
	handle /logout {
		redir https://{hostport}/oauth2/sign_out?rd=https://{hostport}/after-logout 302
	}
	handle /after-logout {
		redir https://{$ID_HOST:invalid.invalid}/api/oidc/end-session?post_logout_redirect_uri=https://{hostport}/logged-out 302
	}

	handle /oauth2/* {
		reverse_proxy 127.0.0.1:14183 {
				transport http {
					dial_timeout 5s
					response_header_timeout 30s
				}
			lb_try_duration 15s
			lb_try_interval 250ms
			header_up X-Real-IP {client_ip}
			header_up X-Forwarded-Proto https
			header_up X-Forwarded-Host {hostport}
			header_up X-Forwarded-Uri {uri}
		}
	}

	handle {
		route {
			request_header -X-Auth-Request-User
			request_header -X-Auth-Request-Email
			forward_auth 127.0.0.1:14183 {
				lb_try_duration 15s
				lb_try_interval 250ms
				uri /oauth2/auth
				header_up X-Real-IP {client_ip}
				header_up X-Forwarded-Proto https
				copy_headers X-Auth-Request-User X-Auth-Request-Email
				@unauthorized status 401
				handle_response @unauthorized {
					@non_doc expression {http.request.header.Sec-Fetch-Dest} != "" && {http.request.header.Sec-Fetch-Dest} != "document"
					handle @non_doc {
						respond "Authentication required." 401
					}
					handle {
						redir * /oauth2/sign_in?rd=https://{hostport}{path} 302
					}
				}
			}
			reverse_proxy 127.0.0.1:49374 {
					transport http {
						dial_timeout 5s
						response_header_timeout 30s
					}
				lb_try_duration 15s
				lb_try_interval 250ms
				header_up Host {hostport}
				header_up X-Forwarded-Proto https
				header_up X-Forwarded-For {client_ip}
			}
		}
	}
	}
	handle_errors {
		@unavail expression {http.error.status_code} >= 502
		handle @unavail {
			header Content-Type "text/html; charset=utf-8"
			respond "<html lang=ja><head><meta charset=utf-8><title>一時的な障害</title></head><body><h1>一時的な障害が発生しています</h1><p>数十秒おいて再読み込みしてください。<br>If this persists, check the gate stack.</p></body></html>" 502
		}
	}
}

# :14447 の入口。Home Assistant（127.0.0.1:8123）をパスキーゲートの背後に置く。
:14447 {
	bind 127.0.0.1
	route {
	header {
		Cache-Control "no-store"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "no-referrer"
		Strict-Transport-Security "max-age=15552000; includeSubDomains"
		-Via
	}

	@wrong_host_ha not host {$HA_HOST:invalid.invalid}
	handle @wrong_host_ha {
		header Content-Type "text/html; charset=utf-8"
		respond "<!doctype html><html lang=ja><head><meta charset=utf-8><meta name=viewport content=width=device-width,initial-scale=1><title>このURLでは開けません / Invalid host</title></head><body><h1>このURLでは開けません</h1><p>正しいURLは <a href=https://{$HA_HOST:invalid.invalid}/>https://{$HA_HOST:invalid.invalid}/</a> です。</p><p lang=en>Invalid host. Please open https://{$HA_HOST:invalid.invalid}/</p></body></html>" 400
	}

	# 他サイトからの強制ログアウトや CSRF を拒否（navigate/document でも非安全メソッドは 403、:14446 と整合）
	@cross_logout expression {http.request.header.Sec-Fetch-Site} == "cross-site" && (({http.request.method} != "GET" && {http.request.method} != "HEAD") || ({http.request.header.Sec-Fetch-Dest} != "document" && {http.request.header.Sec-Fetch-Mode} != "navigate"))
	handle @cross_logout {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}
	# 非安全メソッドと WebSocket の Upgrade GET は Origin が付く場合、
	# リクエスト Host と一致する https://<host> のみ許可し、他サイト Origin を拒否する。
	@bad_origin expression (({http.request.method} != "GET" && {http.request.method} != "HEAD") || ({http.request.method} == "GET" && {http.request.header.Upgrade} != "")) && {http.request.header.Origin} != "" && {http.request.header.Origin} != ("https://" + {http.request.host})
	handle @bad_origin {
		respond "クロスサイトからの操作は許可されていません。 / Cross-site request rejected." 403
	}

	handle /oauth2/* {
		reverse_proxy 127.0.0.1:14184 {
			transport http {
				dial_timeout 5s
				response_header_timeout 30s
			}
			lb_try_duration 15s
			lb_try_interval 250ms
			header_up X-Real-IP {client_ip}
			header_up X-Forwarded-Proto https
			header_up X-Forwarded-Host {hostport}
			header_up X-Forwarded-Uri {uri}
		}
	}

	handle {
		route {
			request_header -X-Auth-Request-User
			request_header -X-Auth-Request-Email
			forward_auth 127.0.0.1:14184 {
				lb_try_duration 15s
				lb_try_interval 250ms
				uri /oauth2/auth
				header_up X-Real-IP {client_ip}
				header_up X-Forwarded-Proto https
				copy_headers X-Auth-Request-User X-Auth-Request-Email
				@unauthorized status 401
				handle_response @unauthorized {
					@non_doc expression {http.request.header.Sec-Fetch-Dest} != "" && {http.request.header.Sec-Fetch-Dest} != "document"
					handle @non_doc {
						respond "Authentication required." 401
					}
					handle {
						redir * /oauth2/sign_in?rd=https://{hostport}{path} 302
					}
				}
			}
			reverse_proxy 127.0.0.1:8123 {
				lb_try_duration 15s
				lb_try_interval 250ms
				header_up Host {host}
				header_up X-Real-IP {client_ip}
				header_up X-Forwarded-For {client_ip}
				header_up X-Forwarded-Proto https
			}
		}
	}
	}
	handle_errors {
		@unavail expression {http.error.status_code} >= 502
		handle @unavail {
			header Content-Type "text/html; charset=utf-8"
			respond "<html lang=ja><head><meta charset=utf-8><title>一時的な障害</title></head><body><h1>一時的な障害が発生しています</h1><p>数十秒おいて再読み込みしてください。<br>If this persists, check the gate stack.</p></body></html>" 502
		}
	}
}

# 監視用の最小エンドポイント。loopback のみで、Cloudflare の ingress には無い。
# Docker healthcheck とローカル監視がここを見る（プロキシ処理を経由しない）。
:14490 {
	bind 127.0.0.1
	@health path /__health
	respond @health 200
	respond 404
}
