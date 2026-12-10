//! Ponte JNI pura para embutir o motor do Infinity Remote no app Android (Expo/Kotlin)
//! sem depender de `flutter_rust_bridge`.
//!
//! As funções de captura MediaProjection e callback de ponteiro (`init`, `onAppStart`,
//! `onVideoFrameUpdate`, `onAudioFrameUpdate`, `setFrameRawEnable`, `setCodecInfo`) já
//! são exportadas em `libs/scrap/src/android/ffi.rs` no mesmo `package ffi; object FFI`.
//! Aqui expomos:
//! - Servidor (cliente Android atendido, sempre assistido, sem AccessibilityService):
//!   `startServer`, `startService`, `stopService`, `refreshScreen`, `setConvite`,
//!   `getDeviceId`, `getEmpresa`, `acceptConnection`, `rejectConnection`, `getClientsState`.
//!   Os eventos de ponteiro remoto chegam em `RemoteScreenService.rustPointerInput` via
//!   `scrap::android::call_main_service_pointer_input` para desenhar o ponteiro guia.
//! - Cliente (técnico no infinity-app controlando PCs e celulares):
//!   `setTecnicoToken`, `clientConnect`, `clientDisconnect`, `clientSendPointer`,
//!   `clientInputText`, `clientInputKey`, `clientSwitchDisplay`.

use std::collections::HashMap;
use std::sync::{atomic::AtomicUsize, Arc, Once, RwLock};

use hbb_common::{
    config::{self, Config, LocalConfig},
    log,
    message_proto::*,
    rendezvous_proto::ConnType,
    tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender},
};
use jni::{
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::{jboolean, jint, jstring},
    JNIEnv, JavaVM,
};
use serde_json::json;

use crate::{
    client::QualityStatus,
    start_server,
    ui_cm_interface::{self, Client as CmClient, ConnectionManager, InvokeUiCM},
    ui_session_interface::{io_loop, InvokeUiSession, Session},
};

static INIT_LOGGER: Once = Once::new();

fn ensure_logger() {
    INIT_LOGGER.call_once(|| {
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Info)
                .with_tag("InfinityRemoteRust"),
        );
    });
}

// ---------------------------------------------------------------------------
// ConnectionManager (servidor Android) -> callbacks em RemoteScreenService
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AndroidJniCMHandler;

impl InvokeUiCM for AndroidJniCMHandler {
    fn add_connection(&self, client: &CmClient) {
        let client_json = serde_json::to_string(client).unwrap_or_default();
        if let Err(e) = scrap::android::call_main_service_set_by_name(
            "add_connection",
            Some(&client_json),
            None,
        ) {
            log::debug!("android_jni add_connection callback fail: {}", e);
        }
    }

    fn remove_connection(&self, id: i32, close: bool) {
        let payload = json!({ "id": id, "close": close }).to_string();
        if let Err(e) = scrap::android::call_main_service_set_by_name(
            "remove_connection",
            Some(&payload),
            None,
        ) {
            log::debug!("android_jni remove_connection callback fail: {}", e);
        }
    }

    fn new_message(&self, id: i32, text: String) {
        let payload = json!({ "id": id, "text": text }).to_string();
        let _ = scrap::android::call_main_service_set_by_name(
            "chat_server_mode",
            Some(&payload),
            None,
        );
    }

    fn change_theme(&self, _dark: String) {}
    fn change_language(&self) {}
    fn show_elevation(&self, _show: bool) {}

    fn update_voice_call_state(&self, client: &CmClient) {
        let client_json = serde_json::to_string(client).unwrap_or_default();
        let _ = scrap::android::call_main_service_set_by_name(
            "update_voice_call_state",
            Some(&client_json),
            None,
        );
    }

    fn file_transfer_log(&self, _action: &str, _log: &str) {}
}

pub fn start_channel(
    rx: UnboundedReceiver<crate::ipc::Data>,
    tx: UnboundedSender<crate::ipc::Data>,
) {
    let cm = ConnectionManager {
        ui_handler: AndroidJniCMHandler,
    };
    std::thread::spawn(move || ui_cm_interface::start_listen(cm, rx, tx));
}

// ---------------------------------------------------------------------------
// Sessões cliente (técnico no infinity-app controlando PC ou celular)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct AndroidClientHandler {
    session_id: String,
    jvm: Option<Arc<JavaVM>>,
    callback: Option<Arc<GlobalRef>>,
}

impl AndroidClientHandler {
    fn emit_event(&self, name: &str, payload: serde_json::Value) {
        let (Some(jvm), Some(cb)) = (&self.jvm, &self.callback) else {
            return;
        };
        let Ok(mut env) = jvm.attach_current_thread_as_daemon() else {
            return;
        };
        let payload_str = payload.to_string();
        let _ = env.with_local_frame(8, |env| {
            let j_name = env.new_string(name)?;
            let j_payload = env.new_string(&payload_str)?;
            env.call_method(
                cb.as_obj(),
                "onSessionEvent",
                "(Ljava/lang/String;Ljava/lang/String;)V",
                &[
                    JValue::Object(&JObject::from(j_name)),
                    JValue::Object(&JObject::from(j_payload)),
                ],
            )?;
            Ok::<_, jni::errors::Error>(JObject::null())
        });
    }

    fn emit_rgba(&self, width: i32, height: i32, data: &[u8]) {
        let (Some(jvm), Some(cb)) = (&self.jvm, &self.callback) else {
            return;
        };
        let Ok(mut env) = jvm.attach_current_thread_as_daemon() else {
            return;
        };
        let _ = env.with_local_frame(8, |env| {
            let arr = env.byte_array_from_slice(data)?;
            env.call_method(
                cb.as_obj(),
                "onRgbaFrame",
                "(II[B)V",
                &[
                    JValue::Int(width),
                    JValue::Int(height),
                    JValue::Object(&JObject::from(arr)),
                ],
            )?;
            Ok::<_, jni::errors::Error>(JObject::null())
        });
    }
}

impl InvokeUiSession for AndroidClientHandler {
    fn set_cursor_data(&self, _cd: CursorData) {}
    fn set_cursor_id(&self, _id: String) {}
    fn set_cursor_position(&self, _cp: CursorPosition) {}

    fn set_display(&self, x: i32, y: i32, w: i32, h: i32, cursor_embedded: bool, scale: f64) {
        self.emit_event(
            "display",
            json!({
                "x": x,
                "y": y,
                "width": w,
                "height": h,
                "cursor_embedded": cursor_embedded,
                "scale": scale,
            }),
        );
    }

    fn switch_display(&self, display: &SwitchDisplay) {
        self.emit_event(
            "switch_display",
            json!({
                "display": display.display,
                "width": display.width,
                "height": display.height,
            }),
        );
    }

    fn set_peer_info(&self, peer_info: &PeerInfo) {
        let displays: Vec<_> = peer_info
            .displays
            .iter()
            .enumerate()
            .map(|(idx, d)| {
                json!({
                    "index": idx,
                    "x": d.x,
                    "y": d.y,
                    "width": d.width,
                    "height": d.height,
                    "name": d.name,
                })
            })
            .collect();
        self.emit_event(
            "peer_info",
            json!({
                "username": peer_info.username,
                "hostname": peer_info.hostname,
                "platform": peer_info.platform,
                "current_display": peer_info.current_display,
                "displays": displays,
            }),
        );
    }

    fn set_displays(&self, displays: &Vec<DisplayInfo>) {
        let list: Vec<_> = displays
            .iter()
            .enumerate()
            .map(|(idx, d)| {
                json!({
                    "index": idx,
                    "x": d.x,
                    "y": d.y,
                    "width": d.width,
                    "height": d.height,
                    "name": d.name,
                })
            })
            .collect();
        self.emit_event("displays", json!({ "displays": list }));
    }

    fn set_platform_additions(&self, _data: &str) {}

    fn on_connected(&self, conn_type: ConnType) {
        self.emit_event(
            "connected",
            json!({ "conn_type": format!("{:?}", conn_type) }),
        );
    }

    fn update_privacy_mode(&self) {}

    fn set_permission(&self, name: &str, value: bool) {
        self.emit_event("permission", json!({ "name": name, "value": value }));
    }

    fn close_success(&self) {
        self.emit_event("closed", json!({ "session_id": self.session_id }));
    }

    fn update_quality_status(&self, _qs: QualityStatus) {}
    fn set_connection_type(&self, is_secured: bool, direct: bool, stream_type: &str) {
        self.emit_event(
            "connection_type",
            json!({
                "secured": is_secured,
                "direct": direct,
                "stream_type": stream_type,
            }),
        );
    }

    fn set_fingerprint(&self, _fingerprint: String) {}
    fn job_error(&self, _id: i32, _err: String, _file_num: i32) {}
    fn job_done(&self, _id: i32, _file_num: i32) {}
    fn clear_all_jobs(&self) {}
    fn new_message(&self, msg: String) {
        self.emit_event("message", json!({ "text": msg }));
    }
    fn update_transfer_list(&self) {}
    fn load_last_job(&self, _cnt: i32, _job_json: &str, _auto_start: bool) {}
    fn update_folder_files(
        &self,
        _id: i32,
        _entries: &Vec<FileEntry>,
        _path: String,
        _is_local: bool,
        _only_count: bool,
    ) {
    }
    fn confirm_delete_files(&self, _id: i32, _i: i32, _name: String) {}
    fn override_file_confirm(
        &self,
        _id: i32,
        _file_num: i32,
        _to: String,
        _is_upload: bool,
        _is_identical: bool,
    ) {
    }
    fn update_block_input_state(&self, _on: bool) {}
    fn job_progress(&self, _id: i32, _file_num: i32, _speed: f64, _finished_size: f64) {}
    fn adapt_size(&self) {}

    fn on_rgba(&self, _display: usize, rgba: &mut scrap::ImageRgb) {
        if rgba.w > 0 && rgba.h > 0 && !rgba.raw.is_empty() {
            self.emit_rgba(rgba.w as i32, rgba.h as i32, &rgba.raw);
        }
    }

    fn msgbox(&self, msgtype: &str, title: &str, text: &str, link: &str, retry: bool) {
        self.emit_event(
            "msgbox",
            json!({
                "type": msgtype,
                "title": title,
                "text": text,
                "link": link,
                "retry": retry,
            }),
        );
    }

    fn clipboard(&self, content: String) {
        self.emit_event("clipboard", json!({ "content": content }));
    }

    fn cancel_msgbox(&self, tag: &str) {
        self.emit_event("cancel_msgbox", json!({ "tag": tag }));
    }

    fn switch_back(&self, _id: &str) {}
    fn portable_service_running(&self, _running: bool) {}
    fn on_voice_call_started(&self) {}
    fn on_voice_call_closed(&self, _reason: &str) {}
    fn on_voice_call_waiting(&self) {}
    fn on_voice_call_incoming(&self) {}

    fn get_rgba(&self, _display: usize) -> *const u8 {
        std::ptr::null()
    }

    fn next_rgba(&self, _display: usize) {}
    fn set_multiple_windows_session(&self, _sessions: Vec<WindowsSession>) {}
    fn set_current_display(&self, disp_idx: i32) {
        self.emit_event("current_display", json!({ "display": disp_idx }));
    }
    fn update_record_status(&self, start: bool) {
        self.emit_event("record_status", json!({ "recording": start }));
    }
    fn printer_request(&self, _id: i32, _path: String) {}
    fn handle_screenshot_resp(&self, _sid: String, _msg: String) {}
    fn handle_terminal_response(&self, _response: TerminalResponse) {}
}

type AndroidSession = Arc<Session<AndroidClientHandler>>;

lazy_static::lazy_static! {
    static ref ANDROID_SESSIONS: RwLock<HashMap<String, AndroidSession>> =
        RwLock::new(HashMap::new());
}

fn jstring_to_string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|v| v.into())
        .unwrap_or_default()
}

fn string_to_jstring(env: &JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|v| v.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

// ---------------------------------------------------------------------------
// Exports JNI (package ffi; object FFI) — Servidor + Utilitários
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_startServer(
    mut env: JNIEnv,
    _class: JClass,
    app_dir: JString,
    custom_client_config: JString,
) {
    ensure_logger();
    log::info!("android_jni: startServer");
    let dir = jstring_to_string(&mut env, &app_dir);
    if !dir.is_empty() {
        *config::APP_DIR.write().unwrap() = dir;
    }
    let cfg = jstring_to_string(&mut env, &custom_client_config);
    if !cfg.is_empty() {
        crate::read_custom_client(&cfg);
    }
    std::thread::spawn(move || start_server(true));
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_startService(_env: JNIEnv, _class: JClass) {
    ensure_logger();
    log::info!("android_jni: startService");
    Config::set_option("stop-service".into(), "".into());
    crate::rendezvous_mediator::reset_needs_deploy_notification();
    crate::rendezvous_mediator::RendezvousMediator::restart();
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_stopService(_env: JNIEnv, _class: JClass) {
    log::info!("android_jni: stopService");
    Config::set_option("stop-service".into(), "Y".into());
    ui_cm_interface::close_all();
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_refreshScreen(_env: JNIEnv, _class: JClass) {
    crate::server::video_service::refresh();
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_translateLocale(
    mut env: JNIEnv,
    _class: JClass,
    locale: JString,
    input: JString,
) -> jstring {
    let input_str = jstring_to_string(&mut env, &input);
    let locale_str = jstring_to_string(&mut env, &locale);
    let res = crate::client::translate_locale(input_str, &locale_str);
    string_to_jstring(&env, &res)
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_getLocalOption(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
) -> jstring {
    let key = jstring_to_string(&mut env, &key);
    let val = LocalConfig::get_option(&key);
    string_to_jstring(&env, &val)
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_getBuildinOption(
    mut env: JNIEnv,
    _class: JClass,
    key: JString,
) -> jstring {
    let key = jstring_to_string(&mut env, &key);
    let val = crate::get_builtin_option(&key);
    string_to_jstring(&env, &val)
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_isServiceClipboardEnabled(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    jboolean::from(crate::server::is_clipboard_service_ok())
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_setConvite(
    mut env: JNIEnv,
    _class: JClass,
    token: JString,
) -> jboolean {
    let token = jstring_to_string(&mut env, &token);
    jboolean::from(crate::infinity::gravar_convite(&token))
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_getDeviceId(env: JNIEnv, _class: JClass) -> jstring {
    string_to_jstring(&env, &Config::get_id())
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_getEmpresa(env: JNIEnv, _class: JClass) -> jstring {
    string_to_jstring(&env, &crate::infinity::empresa())
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_acceptConnection(
    _env: JNIEnv,
    _class: JClass,
    id: jint,
) {
    ui_cm_interface::authorize(id);
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_rejectConnection(
    _env: JNIEnv,
    _class: JClass,
    id: jint,
) {
    ui_cm_interface::close(id);
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_getClientsState(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    string_to_jstring(&env, &ui_cm_interface::get_clients_state())
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_getBuildInfo(env: JNIEnv, _class: JClass) -> jstring {
    let info = json!({
        "api_base": crate::infinity::api_base(),
        "version": crate::VERSION,
    })
    .to_string();
    string_to_jstring(&env, &info)
}

// ---------------------------------------------------------------------------
// Exports JNI (package ffi; object FFI) — Cliente (técnico no infinity-app)
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_setTecnicoToken(
    mut env: JNIEnv,
    _class: JClass,
    token: JString,
) {
    let token = jstring_to_string(&mut env, &token);
    LocalConfig::set_option("access_token".to_owned(), token);
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_clientConnect(
    mut env: JNIEnv,
    _class: JClass,
    session_id: JString,
    peer_id: JString,
    password: JString,
    callback: JObject,
) -> jstring {
    ensure_logger();
    let sid = jstring_to_string(&mut env, &session_id);
    let pid = jstring_to_string(&mut env, &peer_id);
    let pwd = jstring_to_string(&mut env, &password);

    if sid.is_empty() || pid.is_empty() {
        return string_to_jstring(&env, "session_id ou peer_id vazio");
    }

    let jvm = match env.get_java_vm() {
        Ok(vm) => Arc::new(vm),
        Err(e) => return string_to_jstring(&env, &format!("jvm error: {}", e)),
    };
    let cb_ref = if callback.is_null() {
        None
    } else {
        match env.new_global_ref(callback) {
            Ok(r) => Some(Arc::new(r)),
            Err(e) => return string_to_jstring(&env, &format!("callback ref error: {}", e)),
        }
    };

    // Fecha sessão anterior com mesmo ID, se existir
    if let Some(old) = ANDROID_SESSIONS.write().unwrap().remove(&sid) {
        old.close();
    }

    LocalConfig::set_remote_id(&pid);

    let handler = AndroidClientHandler {
        session_id: sid.clone(),
        jvm: Some(jvm),
        callback: cb_ref,
    };

    let session: Session<AndroidClientHandler> = Session {
        password: pwd,
        ui_handler: handler,
        server_keyboard_enabled: Arc::new(RwLock::new(true)),
        server_file_transfer_enabled: Arc::new(RwLock::new(true)),
        server_clipboard_enabled: Arc::new(RwLock::new(true)),
        reconnect_count: Arc::new(AtomicUsize::new(0)),
        ..Default::default()
    };

    session.lc.write().unwrap().initialize(
        pid.clone(),
        ConnType::DEFAULT_CONN,
        None,
        false,
        None,
        None,
        None,
    );

    let session_arc = Arc::new(session.clone());
    ANDROID_SESSIONS
        .write()
        .unwrap()
        .insert(sid, session_arc);

    std::thread::spawn(move || {
        let round = session.connection_round_state.lock().unwrap().new_round();
        io_loop(session, round);
    });

    string_to_jstring(&env, "")
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_clientDisconnect(
    mut env: JNIEnv,
    _class: JClass,
    session_id: JString,
) {
    let sid = jstring_to_string(&mut env, &session_id);
    if let Some(session) = ANDROID_SESSIONS.write().unwrap().remove(&sid) {
        session.close();
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_clientSendPointer(
    mut env: JNIEnv,
    _class: JClass,
    session_id: JString,
    mask: jint,
    x: jint,
    y: jint,
) {
    let sid = jstring_to_string(&mut env, &session_id);
    let session = ANDROID_SESSIONS.read().unwrap().get(&sid).cloned();
    if let Some(s) = session {
        s.send_mouse(mask, x, y, false, false, false, false);
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_clientInputText(
    mut env: JNIEnv,
    _class: JClass,
    session_id: JString,
    text: JString,
) {
    let sid = jstring_to_string(&mut env, &session_id);
    let txt = jstring_to_string(&mut env, &text);
    let session = ANDROID_SESSIONS.read().unwrap().get(&sid).cloned();
    if let Some(s) = session {
        s.input_string(&txt);
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_clientInputKey(
    mut env: JNIEnv,
    _class: JClass,
    session_id: JString,
    name: JString,
    down: jboolean,
    press: jboolean,
    alt: jboolean,
    ctrl: jboolean,
    shift: jboolean,
    command: jboolean,
) {
    let sid = jstring_to_string(&mut env, &session_id);
    let key_name = jstring_to_string(&mut env, &name);
    let session = ANDROID_SESSIONS.read().unwrap().get(&sid).cloned();
    if let Some(s) = session {
        s.input_key(
            &key_name,
            down != 0,
            press != 0,
            alt != 0,
            ctrl != 0,
            shift != 0,
            command != 0,
        );
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_ffi_FFI_clientSwitchDisplay(
    mut env: JNIEnv,
    _class: JClass,
    session_id: JString,
    display: jint,
) {
    let sid = jstring_to_string(&mut env, &session_id);
    let session = ANDROID_SESSIONS.read().unwrap().get(&sid).cloned();
    if let Some(s) = session {
        s.switch_display(display);
    }
}
