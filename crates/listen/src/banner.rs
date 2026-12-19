//! Banner mode (spec 06 §3): fixed bytes from the port's preset and TLS termination. Until R-006
//! builds it, banner ports behave like silent ones.

use tokio::net::TcpStream;

use driveby_record::event::Close;

use crate::conn::Session;
use crate::settings::PortSettings;

/// Serves one connection in banner mode.
pub(crate) async fn serve(
    stream: &TcpStream,
    session: &mut Session<'_>,
    _port: &PortSettings,
) -> Close {
    crate::conn::silent(stream, session).await
}
