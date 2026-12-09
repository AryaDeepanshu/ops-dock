mod app;
mod crypto;
mod db;
mod importer;
mod models;
mod sftp;
mod ssh;
mod terminal;
mod updater;

slint::include_modules!();

fn main() {
    if let Err(err) = app::AppController::start() {
        eprintln!("Fatal error: {err}");
        std::process::exit(1);
    }
}
