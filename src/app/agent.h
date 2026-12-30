// Фоновый процесс без окна: плату вынули, ПК заблокировался.
#pragma once

namespace pl {

int RunAgent();
bool StartAgent();  // от имени обычного пользователя, даже если вызвали из окна администратора
void StopAgent();

}  // namespace pl
