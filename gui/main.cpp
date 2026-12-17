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
#include <QTabWidget>

class MainWindow final : public QMainWindow {
    QLineEdit *folderEdit{};
    QLabel *summary{};
    QTableWidget *results{};
    QPushButton *scanButton{};
    QLineEdit *canaryDirectory{};
    QLineEdit *canaryFile{};
    QLabel *canaryStatus{};
    QProcess *canaryProcess{};

    QString appFile(const QString &name) const {
        return QDir(QCoreApplication::applicationDirPath()).filePath(name);
    }
    QString enginePath() const {
        const QString besideApp = appFile("klewi-engine.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_ENGINE");
    }
    QString canaryPath() const {
        const QString besideApp = appFile("klewi-canary.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_CANARY");
    }
    void chooseFolder() {
        const QString selected = QFileDialog::getExistingDirectory(this, "Select folder to scan");
        if (!selected.isEmpty()) folderEdit->setText(selected);
    }
    void scanFolder() {
        const QString target = folderEdit->text().trimmed();
        if (target.isEmpty() || !QDir(target).exists()) {
            QMessageBox::warning(this, "Klewi Antivirus", "Choose an existing folder first."); return;
        }
        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) {
            QMessageBox::critical(this, "Rust engine not found",
                "Place klewi-engine.exe beside KlewiAntivirus.exe or set KLEWI_ENGINE."); return;
        }
        scanButton->setEnabled(false); scanButton->setText("Scanning...");
        summary->setText("Scanning locally..."); results->setRowCount(0);
        QProcess process; process.start(engine, {target});
        if (!process.waitForStarted(5000) || !process.waitForFinished(-1)) {
            QMessageBox::critical(this, "Scan error", process.errorString());
            scanButton->setEnabled(true); scanButton->setText("Start scan"); return;
        }
        const QByteArray output = process.readAllStandardOutput();
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
            QMessageBox::critical(this, "Engine error", QString::fromUtf8(process.readAllStandardError()));
            scanButton->setEnabled(true); scanButton->setText("Start scan"); return;
        }
        QJsonParseError parseError;
        const QJsonDocument document = QJsonDocument::fromJson(output, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            QMessageBox::critical(this, "Invalid report", "The Rust engine returned invalid JSON.");
            scanButton->setEnabled(true); scanButton->setText("Start scan"); return;
        }
        const QJsonObject report = document.object();
        const QJsonArray findings = report.value("findings").toArray();
        summary->setText(QString("Scanned: %1    Flagged for review: %2    Skipped: %3")
            .arg(report.value("scanned").toInt()).arg(report.value("flagged").toInt())
            .arg(report.value("skipped").toInt()));
        for (const QJsonValue &value : findings) {
            const QJsonObject item = value.toObject(); QStringList reasons;
            for (const QJsonValue &reason : item.value("reasons").toArray()) reasons << reason.toString();
            const int row = results->rowCount(); results->insertRow(row);
            results->setItem(row, 0, new QTableWidgetItem(item.value("status").toString()));
            results->setItem(row, 1, new QTableWidgetItem(item.value("path").toString()));
            results->setItem(row, 2, new QTableWidgetItem(item.value("sha256").toString()));
            results->setItem(row, 3, new QTableWidgetItem(reasons.join("; ")));
        }
        scanButton->setEnabled(true); scanButton->setText("Start scan");
    }
    void createCanary() {
        const QString tool = canaryPath(), dir = canaryDirectory->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool)) {
            QMessageBox::critical(this, "Canary tool not found", "Place klewi-canary.exe beside KlewiAntivirus.exe."); return;
        }
        if (dir.isEmpty()) { QMessageBox::warning(this, "Canary Wallet", "Choose a folder first."); return; }
        QProcess process; process.start(tool, {"create", dir});
        if (!process.waitForStarted(5000) || !process.waitForFinished(10000) || process.exitCode() != 0) {
            QMessageBox::warning(this, "Canary Wallet", QString::fromUtf8(process.readAllStandardError())); return;
        }
        canaryFile->setText(QDir(dir).filePath("wallet.dat"));
        canaryStatus->setText("Test decoy created. It contains no wallet keys or funds.");
        QMessageBox::information(this, "Canary Wallet",
            "Harmless wallet.dat test decoy created. It is not a real cryptocurrency wallet.");
    }
    void startCanaryWatch() {
        const QString tool = canaryPath(), file = canaryFile->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || !QFileInfo::exists(file)) {
            QMessageBox::warning(this, "Canary Wallet", "Create or select an existing test wallet.dat first."); return;
        }
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) return;
        canaryProcess = new QProcess(this);
        connect(canaryProcess, &QProcess::readyReadStandardOutput, this, [this] {
            const QString out = QString::fromUtf8(canaryProcess->readAllStandardOutput()).trimmed();
            if (out.contains("CANARY_TRIGGERED")) canaryStatus->setText("CANARY TRIGGERED — check klewi-canary-events.jsonl");
            else if (out.contains("WATCHING")) canaryStatus->setText("Monitoring changes/deletion. Read-only opens are not detected.");
        });
        connect(canaryProcess, &QProcess::readyReadStandardError, this, [this] {
            canaryStatus->setText(QString::fromUtf8(canaryProcess->readAllStandardError()).trimmed());
        });
        canaryProcess->start(tool, {"watch", file});
        if (!canaryProcess->waitForStarted(5000)) { canaryStatus->setText("Could not start canary monitor."); return; }
        canaryStatus->setText("Starting canary monitor...");
    }
    void stopCanaryWatch() {
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) {
            canaryProcess->terminate();
            if (!canaryProcess->waitForFinished(2000)) canaryProcess->kill();
        }
        if (canaryStatus) canaryStatus->setText("Canary monitor stopped.");
    }
public:
    MainWindow() {
        setWindowTitle("Klewi Antivirus"); resize(1100, 680);
        auto *central = new QWidget(this); auto *layout = new QVBoxLayout(central);
        auto *heading = new QLabel("Klewi Antivirus"); QFont hf = heading->font();
        hf.setPointSize(23); hf.setBold(true); heading->setFont(hf);
        auto *subtitle = new QLabel("Rust scanning engine  •  C++ / Qt 6  •  Windows 10/11");
        subtitle->setStyleSheet("color:#94a3b8;");
        auto *tabs = new QTabWidget(this);
        auto *scanTab = new QWidget(); auto *scanLayout = new QVBoxLayout(scanTab);
        auto *pathRow = new QHBoxLayout(); folderEdit = new QLineEdit();
        folderEdit->setPlaceholderText("Choose a folder to scan...");
        auto *browse = new QPushButton("Browse");
        connect(browse, &QPushButton::clicked, this, [this] { chooseFolder(); });
        pathRow->addWidget(folderEdit, 1); pathRow->addWidget(browse);
        scanButton = new QPushButton("Start scan"); scanButton->setMinimumHeight(44);
        connect(scanButton, &QPushButton::clicked, this, [this] { scanFolder(); });
        summary = new QLabel("Ready. Choose a folder to begin.");
        results = new QTableWidget(0, 4); results->setHorizontalHeaderLabels({"Status","File","SHA-256","Reason"});
        results->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        results->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
        results->setWordWrap(false);
        scanLayout->addLayout(pathRow); scanLayout->addWidget(scanButton);
        scanLayout->addWidget(summary); scanLayout->addWidget(results, 1);
        tabs->addTab(scanTab, "Scanner");

        auto *canaryTab = new QWidget(); auto *cl = new QVBoxLayout(canaryTab);
        auto *info = new QLabel("Create a harmless wallet.dat decoy and monitor it for modification or deletion.\n"
            "It contains no private keys, seed phrase, wallet database, or funds.\n"
            "Read-only file opens are not detected by this lightweight monitor.");
        info->setWordWrap(true); canaryDirectory = new QLineEdit();
        canaryDirectory->setPlaceholderText("Folder where the test wallet.dat will be created...");
        auto *choose = new QPushButton("Choose folder");
        connect(choose, &QPushButton::clicked, this, [this] {
            const QString d = QFileDialog::getExistingDirectory(this, "Choose canary folder");
            if (!d.isEmpty()) canaryDirectory->setText(d);
        });
        auto *dirRow = new QHBoxLayout(); dirRow->addWidget(canaryDirectory, 1); dirRow->addWidget(choose);
        auto *create = new QPushButton("Create fake wallet.dat");
        connect(create, &QPushButton::clicked, this, [this] { createCanary(); });
        canaryFile = new QLineEdit(); canaryFile->setPlaceholderText("Path to wallet.dat test decoy...");
        auto *watch = new QPushButton("Start monitor"); auto *stop = new QPushButton("Stop monitor");
        connect(watch, &QPushButton::clicked, this, [this] { startCanaryWatch(); });
        connect(stop, &QPushButton::clicked, this, [this] { stopCanaryWatch(); });
        auto *watchRow = new QHBoxLayout(); watchRow->addWidget(watch); watchRow->addWidget(stop);
        canaryStatus = new QLabel("Canary Wallet is idle."); canaryStatus->setWordWrap(true);
        cl->addWidget(info); cl->addLayout(dirRow); cl->addWidget(create);
        cl->addWidget(canaryFile); cl->addLayout(watchRow); cl->addWidget(canaryStatus); cl->addStretch(1);
        tabs->addTab(canaryTab, "Canary Wallet");
        layout->addWidget(heading); layout->addWidget(subtitle); layout->addWidget(tabs, 1);
        setCentralWidget(central);
        setStyleSheet("QMainWindow,QWidget{background:#111827;color:#e5e7eb;}"
            "QLineEdit,QTableWidget{background:#1f2937;border:1px solid #374151;padding:7px;}"
            "QPushButton{background:#2563eb;border:0;border-radius:7px;padding:10px 16px;color:white;}"
            "QPushButton:hover{background:#1d4ed8;}"
            "QHeaderView::section{background:#273449;padding:7px;border:0;}"
            "QTabWidget::pane{border:1px solid #374151;}"
            "QTabBar::tab{background:#1f2937;padding:10px 18px;margin-right:3px;}"
            "QTabBar::tab:selected{background:#2563eb;}");
    }
    ~MainWindow() override { stopCanaryWatch(); }
};
int main(int argc, char *argv[]) {
    QApplication app(argc, argv); MainWindow window; window.show(); return app.exec();
}
