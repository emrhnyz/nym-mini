fn main() {
    assert!(
        std::path::Path::new("settings.secret").exists(),
        "settings.secret is missing: copy settings.example to that name and fill it in"
    );
    embuild::espidf::sysenv::output();
}
