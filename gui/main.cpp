#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QMainWindow>
#include <QWidget>

class MainWindow final : public QMainWindow {
    QLineEdit *folderEdit{};
    QLabel *summary{};
    QTableWidget *results{};
    QPushButton *scanButton{};

    QString enginePath() const {
        const QString besideApp =
            QDir(QCoreApplication::applicationDirPath()).filePath("klewi-engine.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_ENGINE");
    }

    void chooseFolder() {
        const QString selected =
            QFileDialog::getExistingDirectory(this, "Select folder to scan");
        if (!selected.isEmpty()) folderEdit->setText(selected);
    }

    void scanFolder() {
        const QString target = folderEdit->text().trimmed();
        if (target.isEmpty() || !QDir(target).exists()) {
            QMessageBox::warning(this, "Klewi Antivirus",
                                 "Choose an existing folder first.");
            return;
        }

        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) {
            QMessageBox::critical(
                this, "Rust engine not found",
                "Place klewi-engine.exe beside KlewiAntivirus.exe or set KLEWI_ENGINE.");
            return;
        }

        scanButton->setEnabled(false);
        scanButton->setText("Scanning...");
        summary->setText("Scanning locally...");
        results->setRowCount(0);

        QProcess process;
        process.start(engine, {target});
        if (!process.waitForStarted(5000) || !process.waitForFinished(-1)) {
            QMessageBox::critical(this, "Scan error", process.errorString());
            scanButton->setEnabled(true);
            scanButton->setText("Start scan");
            return;
        }

        const QByteArray output = process.readAllStandardOutput();
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
            QMessageBox::critical(this, "Engine error",
                                  QString::fromUtf8(process.readAllStandardError()));
            scanButton->setEnabled(true);
            scanButton->setText("Start scan");
            return;
        }

        QJsonParseError parseError;
        const QJsonDocument document =
            QJsonDocument::fromJson(output, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            QMessageBox::critical(this, "Invalid report",
                                  "The Rust engine returned invalid JSON.");
            scanButton->setEnabled(true);
            scanButton->setText("Start scan");
            return;
        }

        const QJsonObject report = document.object();
        const QJsonArray findings = report.value("findings").toArray();
        summary->setText(
            QString("Scanned: %1    Flagged for review: %2    Skipped: %3")
                .arg(report.value("scanned").toInt())
                .arg(report.value("flagged").toInt())
                .arg(report.value("skipped").toInt()));

        for (const QJsonValue &value : findings) {
            const QJsonObject item = value.toObject();
            QStringList reasons;
            for (const QJsonValue &reason : item.value("reasons").toArray())
                reasons << reason.toString();

            const int row = results->rowCount();
            results->insertRow(row);
            results->setItem(row, 0,
                             new QTableWidgetItem(item.value("status").toString()));
            results->setItem(row, 1,
                             new QTableWidgetItem(item.value("path").toString()));
            results->setItem(row, 2,
                             new QTableWidgetItem(item.value("sha256").toString()));
            results->setItem(row, 3,
                             new QTableWidgetItem(reasons.join("; ")));
        }

        scanButton->setEnabled(true);
        scanButton->setText("Start scan");
    }

public:
    MainWindow() {
        setWindowTitle("Klewi Antivirus");
        resize(1100, 680);

        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);

        auto *heading = new QLabel("Klewi Antivirus");
        QFont headingFont = heading->font();
        headingFont.setPointSize(23);
        headingFont.setBold(true);
        heading->setFont(headingFont);

        auto *subtitle = new QLabel(
            "Rust scanning engine  •  C++ / Qt 6  •  Windows 10/11");
        subtitle->setStyleSheet("color:#94a3b8;");

        auto *pathRow = new QHBoxLayout();
        folderEdit = new QLineEdit();
        folderEdit->setPlaceholderText("Choose a folder to scan...");
        auto *browseButton = new QPushButton("Browse");
        connect(browseButton, &QPushButton::clicked, this,
                [this] { chooseFolder(); });
        pathRow->addWidget(folderEdit, 1);
        pathRow->addWidget(browseButton);

        scanButton = new QPushButton("Start scan");
        scanButton->setMinimumHeight(44);
        connect(scanButton, &QPushButton::clicked, this,
                [this] { scanFolder(); });

        summary = new QLabel("Ready. Choose a folder to begin.");
        results = new QTableWidget(0, 4);
        results->setHorizontalHeaderLabels(
            {"Status", "File", "SHA-256", "Reason"});
        results->horizontalHeader()->setSectionResizeMode(
            0, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(
            1, QHeaderView::Stretch);
        results->horizontalHeader()->setSectionResizeMode(
            2, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(
            3, QHeaderView::Stretch);
        results->setWordWrap(false);

        layout->addWidget(heading);
        layout->addWidget(subtitle);
        layout->addLayout(pathRow);
        layout->addWidget(scanButton);
        layout->addWidget(summary);
        layout->addWidget(results, 1);
        setCentralWidget(central);

        setStyleSheet(
            "QMainWindow,QWidget{background:#111827;color:#e5e7eb;}"
            "QLineEdit,QTableWidget{background:#1f2937;border:1px solid #374151;padding:7px;}"
            "QPushButton{background:#2563eb;border:0;border-radius:7px;padding:10px 16px;color:white;}"
            "QPushButton:hover{background:#1d4ed8;}"
            "QHeaderView::section{background:#273449;padding:7px;border:0;}");
    }
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    MainWindow window;
    window.show();
    return app.exec();
}
