import UIKit
import BastionCore

@UIApplicationMain
class AppDelegate: UIResponder, UIApplicationDelegate {

    var window: UIWindow?
    var bastion: Bastion?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {

        let config = BastionConfigCompanion.shared.default()

        let module = BastionModuleKt.bastionModule(config: config)
        let koinApp = KoinApplicationKt.koinApplication { koin in
            koin.modules(module: module)
        }
        koinApp.start()

        let bastion = koinApp.koin.get(clazz: Bastion.self) as! Bastion
        self.bastion = bastion

        let vm = bastion.securityViewModel()
        vm.handle(intent: SecurityIntent.RunAudit())

        Task {
            for await state in vm.state {
                print("Bastion state: overallLevel=\(state.overallLevel), threats=\(state.visibleThreats.count)")
                if state.isBlocking {
                    print("Bastion: BLOCKING — user should not continue")
                }
            }
        }

        return true
    }
}
