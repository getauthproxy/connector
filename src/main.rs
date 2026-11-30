//! `authproxy-connector` binary entry.

use authproxy_connector::cli::{run, Deps};
use authproxy_connector::clock_now_ms;
use authproxy_connector::httpcore::HttpRequest;
use authproxy_connector::tls;
use authproxy_connector::tunnel::Control;

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let ctl = Control::new();

    // Ctrl-C and SIGTERM (`docker stop`): the first one sends GOAWAY(0), lets streams in flight
    // finish (≤ 10 s) and closes 1000; a second one exits at once.
    let handler_ctl = ctl.clone();
    let _ = ctrlc::set_handler(move || {
        if !handler_ctl.request_stop() {
            std::process::exit(130);
        }
    });

    let sleep = |ms: u64| std::thread::sleep(std::time::Duration::from_millis(ms));
    let transport = |req: &HttpRequest| tls::transport(req);
    let deps = Deps {
        transport: &transport,
        sleep: &sleep,
        now_ms: &clock_now_ms,
        ctl,
    };
    std::process::exit(run(&argv, &deps));
}
