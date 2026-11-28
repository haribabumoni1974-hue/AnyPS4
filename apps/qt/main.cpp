#include "main_window.hpp"
#include "anyps4/version.hpp"

#include <QApplication>

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("AnyPS4");
    QApplication::setApplicationVersion(anyps4::kVersion);
    MainWindow window;
    window.show();
    return app.exec();
}
